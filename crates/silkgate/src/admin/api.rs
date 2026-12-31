//! Embedded Web Admin REST API (`/api/*`) and Prometheus `/metrics` dispatcher.

use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::auth_api::{
    AdminAuthVerdict, AdminRequestContext, admin_rate_limited_response,
    evaluate_request_authorization, handle_get_session, handle_post_change_password,
    handle_post_login, handle_post_logout,
};
pub(super) use super::config_view::{AdminConfigView, build_config_view};
use super::credentials::AdminCredentialManager;
use super::telemetry_store::TelemetrySnapshotStore;
use super::ui_assets::{serve_embedded_ui_asset_for_headers, stamp_admin_privacy_headers};
use crate::config::{
    AdminConfigPatch, AsnRuleMode, ConfigError, ConfigStore, CountryRuleMode, GeoIpConfig,
    IpRuleMode, MasterSecret, SilkGateConfig,
};
use crate::core::metrics::GatewayMetrics;
use crate::proxy::acme_manager::AcmeManager;
use crate::proxy::alerts::{AlertDispatcher, AlertTestError, AlertTestRequest};
use crate::proxy::bot_feeds::BotFeedManager;
use crate::proxy::event_log::{EventLogSink, new_shared_event_log_sink};
use crate::proxy::geoip::GeoIpResolver;
use crate::proxy::reverse_proxy::UpstreamClient;
use crate::proxy::sni_tls::ListenerTlsReloadHandle;

/// Maximum JSON request body accepted by `PUT /api/config` (`64 KB`).
pub(super) const MAX_ADMIN_PATCH_BYTES: usize = 64 * 1024;

/// Maximum JSON request body accepted by compact 1-click rule endpoints (`4 KB`).
const MAX_QUICK_RULE_BYTES: usize = 4 * 1024;

/// Control-plane HTTP response body type.
pub type AdminBody = BoxBody<Bytes, hyper::Error>;

/// Shared state served by the embedded Web Admin on the same-port random sub-path mount.
#[derive(Debug, Clone)]
pub struct AdminState {
    /// Hot-reloadable `ArcSwap<SilkGateConfig>` store.
    pub config: Arc<ConfigStore>,
    /// Shared lock-free gateway telemetry and 200-entry intercept log.
    pub metrics: Arc<GatewayMetrics>,
    /// Shared remote crawler CIDR feed manager.
    pub bot_feeds: Arc<BotFeedManager>,
    /// Shared lock-free offline `.mmdb` ASN & Country resolver hot-reloaded on `POST /api/geoip/update`.
    pub geoip: Arc<GeoIpResolver>,
    /// Hashed `sgadmin` credentials & random sub-path manager.
    pub credentials: Arc<AdminCredentialManager>,
    /// Root symmetric secret used to derive stateless AEAD admin session cookies.
    pub master_secret: Arc<MasterSecret>,
    /// Cold-path bounded `0600` telemetry snapshot manager (`telemetry.json`).
    pub telemetry_store: Arc<TelemetrySnapshotStore>,
    /// Live listener TLS reload handle enabling `0ms` Web Admin SNI certificate hot-swaps.
    pub tls_listener: ListenerTlsReloadHandle,
    /// Shared built-in ACME automatic HTTPS manager.
    pub acme: Arc<AcmeManager>,
    /// Shared cold-path anomaly webhook evaluator and test-alert dispatcher.
    pub alerts: Arc<AlertDispatcher>,
    /// Shared upstream reverse-proxy pool notified on configuration reloads to refresh CA trust stores.
    pub upstream: UpstreamClient,
    /// Shared non-blocking `JSONL` audit/event stream flushed prior to on-demand Admin log queries.
    pub event_log: Arc<EventLogSink>,
}

impl AdminState {
    /// Constructs an [`AdminState`] with ephemeral in-memory credentials (useful for standalone API tests).
    #[must_use]
    pub fn new(
        config: Arc<ConfigStore>,
        metrics: Arc<GatewayMetrics>,
        bot_feeds: Arc<BotFeedManager>,
    ) -> Self {
        let (credentials, _report) = AdminCredentialManager::in_memory_ephemeral();
        let initial_cfg = config.load();
        bot_feeds.reconcile_configured_specs_with_cdn(
            &initial_cfg.bots,
            initial_cfg.server.trust_cloudflare_ips,
        );
        drop(initial_cfg);
        let event_log = new_shared_event_log_sink();
        event_log.bind_metrics(&metrics);
        Self {
            config,
            metrics,
            bot_feeds,
            geoip: Arc::new(GeoIpResolver::empty()),
            credentials,
            master_secret: Arc::new(MasterSecret::generate()),
            telemetry_store: TelemetrySnapshotStore::in_memory(),
            tls_listener: ListenerTlsReloadHandle::Unbound,
            acme: Arc::new(AcmeManager::empty()),
            alerts: Arc::new(AlertDispatcher::new()),
            upstream: UpstreamClient::new(),
            event_log,
        }
    }

    /// Assembles an [`AdminState`] directly from shared runtime handles with zero `PBKDF2` work
    /// or ephemeral secret allocations.
    #[must_use]
    pub fn from_parts(
        config: Arc<ConfigStore>,
        metrics: Arc<GatewayMetrics>,
        bot_feeds: Arc<BotFeedManager>,
        geoip: Arc<GeoIpResolver>,
        credentials: Arc<AdminCredentialManager>,
        master_secret: Arc<MasterSecret>,
        telemetry_store: Arc<TelemetrySnapshotStore>,
    ) -> Self {
        let event_log = new_shared_event_log_sink();
        event_log.bind_metrics(&metrics);
        Self {
            config,
            metrics,
            bot_feeds,
            geoip,
            credentials,
            master_secret,
            telemetry_store,
            tls_listener: ListenerTlsReloadHandle::Unbound,
            acme: Arc::new(AcmeManager::empty()),
            alerts: Arc::new(AlertDispatcher::new()),
            upstream: UpstreamClient::new(),
            event_log,
        }
    }

    /// Attaches an explicit [`AdminCredentialManager`] and [`MasterSecret`] shared with the proxy runtime.
    #[must_use]
    pub fn with_credentials(
        mut self,
        credentials: Arc<AdminCredentialManager>,
        master_secret: Arc<MasterSecret>,
    ) -> Self {
        self.credentials = credentials;
        self.master_secret = master_secret;
        self
    }

    /// Attaches the disk-backed [`TelemetrySnapshotStore`] so `POST /api/metrics/reset` flushes durably.
    #[must_use]
    pub fn with_telemetry_store(mut self, telemetry_store: Arc<TelemetrySnapshotStore>) -> Self {
        self.telemetry_store = telemetry_store;
        self
    }

    /// Attaches the shared [`GeoIpResolver`] so `POST /api/geoip/update` hot-swaps `.mmdb` readers immediately.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<GeoIpResolver>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Attaches the bound listener's [`ListenerTlsReloadHandle`] so Web Admin edits hot-swap TLS certificates.
    #[must_use]
    pub fn with_tls_listener(mut self, tls_listener: ListenerTlsReloadHandle) -> Self {
        self.tls_listener = tls_listener;
        self
    }

    /// Attaches the runtime [`AcmeManager`] for live ACME status projections and immediate retry triggers.
    #[must_use]
    pub fn with_acme(mut self, acme: Arc<AcmeManager>) -> Self {
        self.acme = acme;
        self
    }

    /// Attaches the runtime [`AlertDispatcher`] for live delivery status and `POST /api/alerts/test`.
    #[must_use]
    pub fn with_alerts(mut self, alerts: Arc<AlertDispatcher>) -> Self {
        self.alerts = alerts;
        self
    }

    /// Attaches the data-plane [`UpstreamClient`] so configuration reloads refresh cached CA trust stores.
    #[must_use]
    pub fn with_upstream(mut self, upstream: UpstreamClient) -> Self {
        self.upstream = upstream;
        self
    }

    /// Attaches the data-plane [`EventLogSink`] so log queries flush active shards and reloads reopen handles.
    #[must_use]
    pub fn with_event_log(mut self, event_log: Arc<EventLogSink>) -> Self {
        event_log.bind_metrics(&self.metrics);
        self.event_log = event_log;
        self
    }
}

#[derive(Debug, Deserialize)]
struct AllowlistRequest {
    pattern: String,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AsnRuleRequest {
    asn: u32,
    mode: AsnRuleMode,
}

#[derive(Debug, Deserialize)]
struct CountryRuleRequest {
    country: String,
    mode: CountryRuleMode,
}

#[derive(Debug, Deserialize)]
struct IpRuleRequest {
    ip: String,
    mode: IpRuleMode,
}

/// Handles a single Web Admin HTTP request mounted under the secret random sub-path (`/<slug>/`).
///
/// # Errors
///
/// Infallible (`Result<_, Infallible>`); errors translate into structured HTTP status responses.
pub async fn handle_admin_request_with_context(
    state: Arc<AdminState>,
    context: AdminRequestContext,
    sub_path: String,
    request: Request<Incoming>,
) -> Result<Response<AdminBody>, std::convert::Infallible> {
    let config = state.config.load();
    let path = sub_path.as_str();

    if request.method() == Method::GET && path == "/api/auth/session" {
        return Ok(stamp_admin_privacy_headers(handle_get_session(
            &state,
            &config,
            &context,
            request.headers(),
        )));
    }
    if request.method() == Method::POST && path == "/api/auth/login" {
        let res = handle_post_login(&state, &config, &context, request).await;
        return Ok(stamp_admin_privacy_headers(res));
    }
    if request.method() == Method::POST && path == "/api/auth/logout" {
        return Ok(stamp_admin_privacy_headers(handle_post_logout(
            &state,
            &config,
            &context,
            request.uri(),
            request.headers(),
        )));
    }

    match evaluate_request_authorization(
        &state,
        &config,
        &context,
        request.method(),
        path,
        request.uri(),
        request.headers(),
    ) {
        AdminAuthVerdict::Authorized => {}
        AdminAuthVerdict::Unauthorized => {
            return Ok(stamp_admin_privacy_headers(admin_json(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"admin_unauthorized"}"#,
            )));
        }
        AdminAuthVerdict::InsufficientScope => {
            return Ok(stamp_admin_privacy_headers(admin_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"insufficient_token_scope"}"#,
            )));
        }
        AdminAuthVerdict::CsrfRejected(reason) => {
            return Ok(stamp_admin_privacy_headers(admin_json(
                StatusCode::FORBIDDEN,
                reason.error_json(),
            )));
        }
        AdminAuthVerdict::RateLimited { retry_after_secs } => {
            return Ok(stamp_admin_privacy_headers(admin_rate_limited_response(
                retry_after_secs,
            )));
        }
    }

    let config_arc = Arc::clone(&config);
    drop(config);
    let response =
        dispatch_authorized_admin_route(&state, config_arc, &context, path, request).await;

    Ok(stamp_admin_privacy_headers(response))
}

async fn dispatch_authorized_admin_route(
    state: &Arc<AdminState>,
    config: Arc<SilkGateConfig>,
    context: &AdminRequestContext,
    path: &str,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    match (request.method(), path) {
        (&Method::POST, "/api/auth/password") => {
            handle_post_change_password(state, &config, context, request).await
        }
        (&Method::GET | &Method::HEAD, "/metrics") => {
            state.event_log.drain_pending_drops(&state.metrics);
            let prometheus_text = state.metrics.render_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_admin_body(Bytes::from(prometheus_text)))
                .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())))
        }
        (&Method::GET, "/api/metrics") => {
            state.event_log.drain_pending_drops(&state.metrics);
            let snapshot = state.metrics.snapshot();
            let body = serde_json::to_string(&snapshot).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        (&Method::POST, "/api/metrics/reset") => {
            drop(config);
            handle_post_reset_metrics(state).await
        }
        (&Method::GET, "/api/intercepts") => {
            let items = state.metrics.recent_intercepts();
            let config_revision = state.config.revision();
            let body = serde_json::json!({
                "items": items,
                "config_revision": config_revision,
            })
            .to_string();
            admin_json(StatusCode::OK, &body)
        }
        (&Method::GET, "/api/logs") => {
            super::audit_log_api::handle_get_audit_logs(state, config, request.uri().query()).await
        }
        (&Method::GET, "/api/logs/export") => {
            super::audit_log_api::handle_export_audit_logs(state, config, request.uri().query())
                .await
        }
        (&Method::GET, "/api/config") => config_view_response(&config, state),
        (&Method::PUT, "/api/config") => {
            drop(config);
            handle_put_config(state, request).await
        }
        (&Method::GET, "/api/config/toml") => super::toml_api::handle_get_raw_toml(state),
        (&Method::POST, "/api/config/validate") => {
            drop(config);
            super::toml_api::handle_post_validate_toml(state, request).await
        }
        (&Method::PUT, "/api/config/toml") => {
            drop(config);
            super::toml_api::handle_put_raw_toml(state, request).await
        }
        (&Method::POST, "/api/routes/allowlist") => {
            drop(config);
            handle_post_allowlist(state, request).await
        }
        (&Method::POST, "/api/geoip/asn-rule") => {
            drop(config);
            handle_post_asn_rule(state, request).await
        }
        (&Method::POST, "/api/geoip/country-rule") => {
            drop(config);
            handle_post_country_rule(state, request).await
        }
        (&Method::POST, "/api/geoip/update") => {
            let geoip_snapshot = config.geoip.clone();
            drop(config);
            handle_post_geoip_update(state, geoip_snapshot).await
        }
        (&Method::POST, "/api/security/ip-rule") => {
            drop(config);
            handle_post_ip_rule(state, request).await
        }
        (&Method::POST, "/api/bots/feeds/sync") => {
            drop(config);
            let _ = state.bot_feeds.sync_now().await;
            let fresh = state.config.load();
            config_view_response(&fresh, state)
        }
        (&Method::POST, "/api/tls/acme/retry") => {
            drop(config);
            state.acme.trigger_immediate_retry();
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let fresh = state.config.load();
            config_view_response(&fresh, state)
        }
        (&Method::POST, "/api/alerts/test") => {
            let config_snapshot = Arc::clone(&config);
            drop(config);
            handle_post_test_alert(state, &config_snapshot, request).await
        }
        (&Method::POST, "/api/bots/discover-origin") => {
            let config_snapshot = Arc::clone(&config);
            drop(config);
            super::origin_discovery::handle_post_discover_origin(
                state,
                &config_snapshot,
                context,
                request,
            )
            .await
        }
        (&Method::POST, "/api/config/reload") => {
            drop(config);
            handle_post_reload_config(state)
        }
        (&Method::GET | &Method::HEAD, asset_path) if !asset_path.starts_with("/api/") => {
            serve_embedded_ui_asset_for_headers(asset_path, request.headers())
        }
        _ => admin_json(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
    }
}

fn config_view_response(config: &SilkGateConfig, state: &AdminState) -> Response<AdminBody> {
    let view = build_config_view(config, state);
    let body = serde_json::to_string(&view).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

fn config_mutation_response(
    result: Result<Arc<SilkGateConfig>, ConfigError>,
    state: &AdminState,
) -> Response<AdminBody> {
    match result {
        Ok(updated) => config_view_response(&updated, state),
        Err(err) => admin_error_json(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

async fn read_bounded_json<T: DeserializeOwned>(
    request: Request<Incoming>,
    max_bytes: usize,
    malformed_error_code: &'static str,
) -> Result<T, Response<AdminBody>> {
    let limited = Limited::new(request.into_body(), max_bytes);
    let Ok(collected_res) =
        tokio::time::timeout(std::time::Duration::from_secs(10), limited.collect()).await
    else {
        return Err(admin_error_json(
            StatusCode::REQUEST_TIMEOUT,
            "request_body_timeout",
        ));
    };
    let Ok(collected) = collected_res else {
        return Err(admin_error_json(
            StatusCode::BAD_REQUEST,
            "request_body_too_large",
        ));
    };
    serde_json::from_slice::<T>(&collected.to_bytes())
        .map_err(|_| admin_error_json(StatusCode::BAD_REQUEST, malformed_error_code))
}

fn handle_post_reload_config(state: &AdminState) -> Response<AdminBody> {
    match state.config.reload_from_disk_preserving_startup_and_commit(
        |candidate| {
            state
                .tls_listener
                .prepare_update_with_acme(candidate, Some(&state.acme))
        },
        |fresh, prepared_tls| {
            state.tls_listener.commit_update(prepared_tls);
            state.acme.notify_config_changed(fresh);
            state.alerts.notify_config_changed(fresh);
            state.upstream.notify_config_reloaded();
            state.geoip.reload_if_changed(&fresh.geoip);
            state.bot_feeds.reconcile_configured_specs_with_cdn(
                &fresh.bots,
                fresh.server.trust_cloudflare_ips,
            );
            state
                .metrics
                .gearbox
                .sync_config(fresh.gearbox.enabled, fresh.gearbox.sensitivity);
            state
                .metrics
                .reconcile_site_trends(&fresh.configured_site_trend_keys());
            state.event_log.reopen();
        },
    ) {
        Ok((fresh, _deferred)) => config_view_response(&fresh, state),
        Err(err) => admin_error_json(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

async fn handle_put_config(state: &AdminState, request: Request<Incoming>) -> Response<AdminBody> {
    let patch: AdminConfigPatch =
        match read_bounded_json(request, MAX_ADMIN_PATCH_BYTES, "malformed_patch_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    let has_feeds_patch = patch.bots.is_some() || patch.trust_cloudflare_ips.is_some();

    match state.config.apply_admin_patch_and_commit(
        &patch,
        |candidate| {
            state
                .tls_listener
                .prepare_update_with_acme(candidate, Some(&state.acme))
        },
        |updated, prepared_tls| {
            state.tls_listener.commit_update(prepared_tls);
            state.acme.notify_config_changed(updated);
            state.alerts.notify_config_changed(updated);
            state.upstream.notify_config_reloaded();
            state
                .metrics
                .gearbox
                .sync_config(updated.gearbox.enabled, updated.gearbox.sensitivity);
            state
                .metrics
                .reconcile_site_trends(&updated.configured_site_trend_keys());
            if has_feeds_patch {
                state.bot_feeds.reconcile_configured_specs_with_cdn(
                    &updated.bots,
                    updated.server.trust_cloudflare_ips,
                );
            }
        },
    ) {
        Ok(updated) => {
            if has_feeds_patch {
                let feed_manager = Arc::clone(&state.bot_feeds);
                if !updated.bots.auto_sync_official_feeds && updated.bots.remote_feeds.is_empty() {
                    let _ = feed_manager.sync_now().await;
                } else {
                    tokio::spawn(async move {
                        let _ = feed_manager.sync_now().await;
                    });
                }
            }
            config_view_response(&updated, state)
        }
        Err(err) => admin_error_json(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

async fn handle_post_allowlist(
    state: &AdminState,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: AllowlistRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_allowlist_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    config_mutation_response(
        state.config.prepend_exempt_route_for_host_and_commit(
            payload.host.as_deref(),
            &payload.pattern,
            |updated| {
                state
                    .metrics
                    .reconcile_site_trends(&updated.configured_site_trend_keys());
            },
        ),
        state,
    )
}

async fn handle_post_asn_rule(
    state: &AdminState,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: AsnRuleRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_asn_rule_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    config_mutation_response(
        state.config.upsert_asn_rule(payload.asn, payload.mode),
        state,
    )
}

async fn handle_post_country_rule(
    state: &AdminState,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: CountryRuleRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_country_rule_json").await
        {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    config_mutation_response(
        state
            .config
            .upsert_country_rule(&payload.country, payload.mode),
        state,
    )
}

async fn handle_post_ip_rule(
    state: &AdminState,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: IpRuleRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_ip_rule_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    config_mutation_response(
        state.config.upsert_ip_rule(&payload.ip, payload.mode),
        state,
    )
}

async fn handle_post_geoip_update(
    state: &AdminState,
    geoip_snapshot: GeoIpConfig,
) -> Response<AdminBody> {
    let Some(_update_guard) = state.geoip.try_lock_update() else {
        return admin_error_json(StatusCode::CONFLICT, "geoip_update_in_progress");
    };
    match crate::proxy::geoip_update::update_public_mmdb_databases(&geoip_snapshot, None).await {
        Ok(_) => {
            let fresh = state.config.load();
            state.geoip.reload_if_changed(&fresh.geoip);
            config_view_response(&fresh, state)
        }
        Err(err) => admin_error_json(StatusCode::BAD_GATEWAY, &err),
    }
}

async fn handle_post_test_alert(
    state: &AdminState,
    config: &SilkGateConfig,
    request: Request<Incoming>,
) -> Response<AdminBody> {
    let payload: AlertTestRequest =
        match read_bounded_json(request, MAX_QUICK_RULE_BYTES, "malformed_alert_test_json").await {
            Ok(parsed) => parsed,
            Err(error_response) => return error_response,
        };
    match state.alerts.send_test_alert(config, payload).await {
        Ok(report) => {
            let body = serde_json::to_string(&report).unwrap_or_else(|_| String::from("{}"));
            admin_json(StatusCode::OK, &body)
        }
        Err(AlertTestError::InProgress) => {
            admin_error_json(StatusCode::CONFLICT, "alert_test_in_progress")
        }
        Err(AlertTestError::RateLimited) => {
            admin_error_json(StatusCode::TOO_MANY_REQUESTS, "alert_test_rate_limited")
        }
        Err(AlertTestError::InvalidInput(msg)) => admin_error_json(StatusCode::BAD_REQUEST, &msg),
        Err(AlertTestError::DeliveryFailed(msg)) => admin_error_json(StatusCode::BAD_GATEWAY, &msg),
    }
}

async fn handle_post_reset_metrics(state: &AdminState) -> Response<AdminBody> {
    let snapshot = state.metrics.reset_cumulative();
    state.alerts.reset_incidents();
    let store_ref = Arc::clone(&state.telemetry_store);
    let metrics_ref = Arc::clone(&state.metrics);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = store_ref.force_flush(&metrics_ref);
    })
    .await;
    let body = serde_json::to_string(&snapshot).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

pub(super) fn admin_error_json(status: StatusCode, error_message: &str) -> Response<AdminBody> {
    let body = serde_json::json!({ "error": error_message }).to_string();
    admin_json(status, &body)
}

pub(super) fn admin_json(status: StatusCode, body: &str) -> Response<AdminBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_admin_body(Bytes::from(body.to_owned())))
        .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())))
}

pub(super) fn full_admin_body(bytes: Bytes) -> AdminBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}
