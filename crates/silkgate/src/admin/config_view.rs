//! Read-only Admin configuration and passive proxy-topology diagnostics view projection (`GET /api/config`).

use serde::Serialize;

use super::api::AdminState;
use crate::config::{
    AlertsConfig, BotsConfig, ChallengePageConfig, CustomAlertRuleConfig, EmailAlertConfig,
    EventLogMode, GearboxConfig, GeoIpConfig, LogDetail, LogScope, LoggingConfig, ProtectionMode,
    RouteRule, SecurityConfig, SilkGateConfig, SiteConfig, TlsConfig,
};
use crate::core::alerts_email::SmtpTlsMode;
use crate::core::alerts_format::WebhookFormat;
use crate::core::metrics::GatewayMetrics;
use crate::proxy::acme_manager::AcmeStatusView;
use crate::proxy::alerts::AlertsStatusView;
use crate::proxy::bot_feeds::BotFeedsStatusView;

#[derive(Debug, Serialize)]
pub(super) struct AdminConfigView {
    config_revision: u64,
    proxy_bind: String,
    upstream_target: String,
    expose_identity_headers: bool,
    default_locale: &'static str,
    auth_required: bool,
    admin_username: String,
    admin_entry_path: Option<String>,
    tls: TlsView,
    acme_status: AcmeStatusView,
    security: SecurityView,
    challenge: ChallengePageConfig,
    bots: BotsConfig,
    bot_feeds_status: BotFeedsStatusView,
    geoip: GeoIpView,
    diagnostics: TopologyDiagnosticsView,
    gearbox: GearboxConfig,
    logging: LoggingView,
    alerts: AlertsView,
    alerts_status: AlertsStatusView,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sites: Vec<SiteView>,
    routes: Vec<RouteRule>,
}

#[derive(Debug, Clone, Serialize)]
struct TlsView {
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_file: Option<String>,
    has_manual_tls: bool,
    acme_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_email: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    acme_domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_directory_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_redirect_bind: Option<String>,
}

impl From<&TlsConfig> for TlsView {
    fn from(tls: &TlsConfig) -> Self {
        Self {
            cert_file: tls.cert_file.as_ref().map(|p| p.display().to_string()),
            key_file: tls.key_file.as_ref().map(|p| p.display().to_string()),
            has_manual_tls: tls.files().is_some(),
            acme_enabled: tls.acme_enabled,
            acme_email: tls.acme_email.clone(),
            acme_domains: tls.acme_domains.clone(),
            acme_directory_url: tls.acme_directory_url.clone(),
            http_redirect_bind: tls.http_redirect_bind.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct SiteView {
    host: String,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    preserve_host: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_file: Option<String>,
    has_custom_tls: bool,
}

impl From<&SiteConfig> for SiteView {
    fn from(site: &SiteConfig) -> Self {
        Self {
            host: site.host.clone(),
            target: site.target.clone(),
            preserve_host: site.preserve_host,
            target_host: site.target_host.clone(),
            target_sni: site.target_sni.clone(),
            cert_file: site
                .cert_file
                .as_ref()
                .map(|path| path.display().to_string()),
            key_file: site
                .key_file
                .as_ref()
                .map(|path| path.display().to_string()),
            has_custom_tls: site.tls_files().is_some(),
        }
    }
}

#[derive(Debug, Serialize)]
struct EmailAlertsView {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    smtp_host: Option<String>,
    smtp_port: u16,
    tls: SmtpTlsMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    password_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_name: Option<String>,
    to: Vec<String>,
}

impl From<&EmailAlertConfig> for EmailAlertsView {
    fn from(email: &EmailAlertConfig) -> Self {
        Self {
            enabled: email.enabled,
            smtp_host: email.normalized_host().map(str::to_owned),
            smtp_port: email.smtp_port,
            tls: email.tls,
            username: email.normalized_username().map(str::to_owned),
            password_configured: email.has_password(),
            from: email
                .from
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            from_name: email
                .from_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            to: email.normalized_recipients(),
        }
    }
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "1:1 JSON projection of independent [alerts] toggle switches and secret state for Web Admin UI"
)]
struct AlertsView {
    enabled: bool,
    webhook_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    webhook_url: Option<String>,
    secret_configured: bool,
    format: WebhookFormat,
    locale: &'static str,
    cooldown_secs: u32,
    origin_5xx_per_min: u32,
    blocked_403_per_min: u32,
    api_abuse_per_min: u32,
    admin_login_failed_per_min: u32,
    block_spike_per_min: u32,
    cert_expiry_days: u32,
    notify_resolved: bool,
    email: EmailAlertsView,
    rules: Vec<CustomAlertRuleConfig>,
}

impl From<&AlertsConfig> for AlertsView {
    fn from(alerts: &AlertsConfig) -> Self {
        Self {
            enabled: alerts.enabled,
            webhook_enabled: alerts.webhook_enabled,
            webhook_url: alerts.normalized_webhook_url().map(str::to_owned),
            secret_configured: alerts.has_secret(),
            format: alerts.format,
            locale: alerts.locale.as_str(),
            cooldown_secs: alerts.cooldown_secs,
            origin_5xx_per_min: alerts.origin_5xx_per_min,
            blocked_403_per_min: alerts.blocked_403_per_min,
            api_abuse_per_min: alerts.api_abuse_per_min,
            admin_login_failed_per_min: alerts.admin_login_failed_per_min,
            block_spike_per_min: alerts.block_spike_per_min,
            cert_expiry_days: alerts.cert_expiry_days,
            notify_resolved: alerts.notify_resolved,
            email: EmailAlertsView::from(&alerts.email),
            rules: alerts.rules.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "1:1 JSON projection of independent [logging] toggle switches for Web Admin UI"
)]
struct LoggingView {
    event_log: EventLogMode,
    scope: LogScope,
    detail: LogDetail,
    file: String,
    max_file_size_mb: u32,
    max_files: u32,
    compress_rotated: bool,
    exclude_health_checks: bool,
    exclude_static_assets: bool,
    redact_sensitive_query: bool,
    propagate_request_id: bool,
    exclude_paths: Vec<String>,
}

impl From<&LoggingConfig> for LoggingView {
    fn from(logging: &LoggingConfig) -> Self {
        Self {
            event_log: logging.event_log,
            scope: logging.scope,
            detail: logging.detail,
            file: logging.file.display().to_string(),
            max_file_size_mb: logging.max_file_size_mb,
            max_files: logging.max_files,
            compress_rotated: logging.compress_rotated,
            exclude_health_checks: logging.exclude_health_checks,
            exclude_static_assets: logging.exclude_static_assets,
            redact_sensitive_query: logging.redact_sensitive_query,
            propagate_request_id: logging.propagate_request_id,
            exclude_paths: logging.exclude_paths.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct TopologyDiagnosticsView {
    untrusted_private_proxy_hits: u64,
    untrusted_private_proxy_ip: Option<String>,
    untrusted_cdn_suspected: bool,
    untrusted_cdn_hits: u64,
    untrusted_cdn_sample_ip: Option<String>,
    missing_forwarded_proto_hits: u64,
    trusted_proxies: Vec<String>,
    trust_cloudflare_ips: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    real_ip_header: Option<String>,
}

#[derive(Debug, Serialize)]
struct GeoIpView {
    asn_db_file: String,
    country_db_file: String,
    asn_db_loaded: bool,
    country_db_loaded: bool,
    escalate_datacenter_asn: bool,
    escalate_asns: Vec<u32>,
    deny_asns: Vec<u32>,
    target_countries: Vec<String>,
    non_target_action: &'static str,
    escalate_countries: Vec<String>,
    deny_countries: Vec<String>,
}

impl From<&GeoIpConfig> for GeoIpView {
    fn from(geoip: &GeoIpConfig) -> Self {
        Self {
            asn_db_file: geoip.asn_db_file.display().to_string(),
            country_db_file: geoip.country_db_file.display().to_string(),
            asn_db_loaded: geoip.asn_db_file.is_file(),
            country_db_loaded: geoip.country_db_file.is_file(),
            escalate_datacenter_asn: geoip.escalate_datacenter_asn,
            escalate_asns: geoip.escalate_asns.clone(),
            deny_asns: geoip.deny_asns.clone(),
            target_countries: geoip
                .target_countries
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
            non_target_action: geoip.non_target_action.as_str(),
            escalate_countries: geoip
                .escalate_countries
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
            deny_countries: geoip
                .deny_countries
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "1:1 JSON projection of independent [security] toggle switches for Web Admin UI"
)]
struct SecurityView {
    protection_mode: ProtectionMode,
    cookie_name: String,
    cookie_domain: Option<String>,
    auto_inject_sdk: bool,
    api_sig_domains: Vec<String>,
    cookie_ttl_secs: u32,
    spa_grace_secs: u32,
    strict_ip_binding: bool,
    exempt_static_assets: bool,
    verify_rate_limit_per_min: u32,
    bypass_token_configured: bool,
    allow_ips: Vec<String>,
    deny_ips: Vec<String>,
}

impl From<&SecurityConfig> for SecurityView {
    fn from(security: &SecurityConfig) -> Self {
        Self {
            protection_mode: security.protection_mode,
            cookie_name: security.cookie_name.clone(),
            cookie_domain: security.cookie_domain.clone(),
            auto_inject_sdk: security.auto_inject_sdk,
            api_sig_domains: security.api_sig_domains.clone(),
            cookie_ttl_secs: security.cookie_ttl_secs,
            spa_grace_secs: security.spa_grace_secs,
            strict_ip_binding: security.strict_ip_binding,
            exempt_static_assets: security.exempt_static_assets,
            verify_rate_limit_per_min: security.verify_rate_limit_per_min,
            bypass_token_configured: security.has_bypass_token(),
            allow_ips: security.allow_ips.iter().map(ToString::to_string).collect(),
            deny_ips: security.deny_ips.iter().map(ToString::to_string).collect(),
        }
    }
}

pub(super) fn build_config_view(config: &SilkGateConfig, state: &AdminState) -> AdminConfigView {
    let admin_entry_path = config
        .admin
        .enabled
        .then(|| format!("{}/", state.credentials.entry_path()));
    AdminConfigView {
        config_revision: state.config.revision(),
        proxy_bind: config.server.bind.clone(),
        upstream_target: config.server.target.clone(),
        expose_identity_headers: config.server.expose_identity_headers,
        default_locale: config.admin.default_locale.as_str(),
        auth_required: true,
        admin_username: state.credentials.username(),
        admin_entry_path,
        tls: TlsView::from(&config.tls),
        acme_status: state.acme.status_view(config),
        security: SecurityView::from(&config.security),
        challenge: config.challenge.clone(),
        bots: config.bots.clone(),
        bot_feeds_status: state
            .bot_feeds
            .status_view_with_cdn(&config.bots, config.server.trust_cloudflare_ips),
        geoip: GeoIpView::from(&config.geoip),
        diagnostics: build_topology_diagnostics(config, &state.metrics),
        gearbox: config.gearbox,
        logging: LoggingView::from(&config.logging),
        alerts: AlertsView::from(&config.alerts),
        alerts_status: state.alerts.status_view(config),
        sites: config.sites.iter().map(SiteView::from).collect(),
        routes: config.routes.clone(),
    }
}

fn build_topology_diagnostics(
    config: &SilkGateConfig,
    metrics: &GatewayMetrics,
) -> TopologyDiagnosticsView {
    let raw = metrics.diagnostics.snapshot();
    let active_private_ip = raw
        .untrusted_private_proxy_ip
        .filter(|&ip| !config.is_trusted_proxy_ip(ip));
    let active_private_hits = if active_private_ip.is_some() {
        raw.untrusted_private_proxy_hits
    } else {
        0
    };

    let active_cdn_ip = raw
        .untrusted_cdn_sample_ip
        .filter(|&ip| !config.is_trusted_proxy_ip(ip) && !config.is_cloudflare_proxy_ip(ip));
    let active_cdn_suspected = raw.untrusted_cdn_suspected && active_cdn_ip.is_some();
    let active_cdn_hits = if active_cdn_suspected {
        raw.untrusted_public_proxy_header_hits
    } else {
        0
    };

    TopologyDiagnosticsView {
        untrusted_private_proxy_hits: active_private_hits,
        untrusted_private_proxy_ip: active_private_ip.map(|ip| ip.to_string()),
        untrusted_cdn_suspected: active_cdn_suspected,
        untrusted_cdn_hits: active_cdn_hits,
        untrusted_cdn_sample_ip: active_cdn_ip.map(|ip| ip.to_string()),
        missing_forwarded_proto_hits: raw.missing_forwarded_proto_hits,
        trusted_proxies: config
            .server
            .trusted_proxies
            .iter()
            .map(ToString::to_string)
            .collect(),
        trust_cloudflare_ips: config.server.trust_cloudflare_ips,
        real_ip_header: config.server.real_ip_header.clone(),
    }
}
