//! Typed `silkgate.toml` configuration schema and environment override loader.

use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use silkgate_proto::GateLevel;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use super::alerts::AlertsConfig;
pub use super::bot_feeds::{BotPolicyAction, BotsConfig};
use super::challenge::ChallengePageConfig;
use super::gearbox::GearboxConfig;
use super::geoip::GeoIpConfig;
use super::logging::{EventLogMode, LogDetail, LogScope, LoggingConfig};
use super::routes::default_routes;
pub use super::routes::{ResolvedRoutePolicy, RouteGateLevel, RouteRule};
pub use super::security::{IpRuleMode, ProtectionMode, SecurityConfig, parse_flexible_ip_net};
pub use super::server::{ServerConfig, TlsConfig};
pub use super::sites::{ResolvedUpstreamOrigin, SiteConfig};

/// Errors produced when loading, parsing, validating, or persisting `SilkGate` configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Filesystem read/write failure with path context.
    #[error("configuration I/O error at `{path}`: {source}")]
    Io {
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax or type mismatch during deserialization.
    #[error("failed to parse `silkgate.toml`: {0}")]
    TomlParse(#[from] toml::de::Error),
    /// Invalid TOML document encountered during comment-preserving `toml_edit` mutation.
    #[error("failed to edit `silkgate.toml`: {0}")]
    TomlEdit(#[from] toml_edit::TomlError),
    /// Semantic validation failure on parsed configuration values.
    #[error("invalid configuration: {0}")]
    Validation(String),
    /// Malformed `MASTER_SECRET` encoding.
    #[error("invalid master secret: {0}")]
    SecretEncoding(String),
}

/// Supported UI locales for the embedded Web Admin panel and challenge widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiLocale {
    /// Detect locale automatically from browser `navigator.language` / `Accept-Language`.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// English (`en`).
    #[serde(rename = "en")]
    En,
    /// Simplified Chinese (`zh-CN`).
    #[serde(rename = "zh-CN", alias = "zh-cn")]
    ZhCn,
}

impl UiLocale {
    /// Canonical TOML/JSON string identifier for this locale.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::En => "en",
            Self::ZhCn => "zh-CN",
        }
    }
}

/// Embedded zero-DB Web Admin control-plane settings (`[admin]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Mounts the Web Admin Console and Prometheus `/metrics` on the gateway listener (`server.bind`
    /// / `server.unix_socket`) under a secret randomly generated sub-path protected by `sgadmin` +
    /// `PBKDF2-HMAC-SHA384` hashed credentials (`true` by default).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional path to the `0600` hashed `sgadmin` credentials & random sub-path file
    /// (defaults to `admin.cred` inside the same directory as `security.master_secret_file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<PathBuf>,
    /// Optional path to the bounded `0600` cold-path cumulative telemetry snapshot file
    /// (defaults to `telemetry.json` inside the same directory as `security.master_secret_file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_file: Option<PathBuf>,
    /// Optional high-entropy Bearer token (`24..=256` printable ASCII chars) accepted by API/CLI/Prometheus clients alongside `sgadmin` login.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// Optional read-only high-entropy Bearer token (`24..=256` printable ASCII chars) accepted
    /// exclusively on `GET/HEAD /metrics`, `GET /api/metrics`, and `GET /api/intercepts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_token: Option<String>,
    /// Default UI locale when the browser has no saved preference.
    #[serde(default)]
    pub default_locale: UiLocale,
}

impl Drop for AdminConfig {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.auth_token {
            secret.zeroize();
        }
        if let Some(secret) = &mut self.metrics_token {
            secret.zeroize();
        }
    }
}

impl fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminConfig")
            .field("enabled", &self.enabled)
            .field("credentials_file", &self.credentials_file)
            .field("telemetry_file", &self.telemetry_file)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "metrics_token",
                &self.metrics_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("default_locale", &self.default_locale)
            .finish()
    }
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            credentials_file: None,
            telemetry_file: None,
            auth_token: None,
            metrics_token: None,
            default_locale: UiLocale::Auto,
        }
    }
}

impl AdminConfig {
    /// Resolves the effective bearer token from `SILKGATE_ADMIN_TOKEN` or `admin.auth_token` inside a zeroizing guard.
    #[must_use]
    pub fn effective_auth_token(&self) -> Option<Zeroizing<String>> {
        if let Ok(env_token) = std::env::var("SILKGATE_ADMIN_TOKEN") {
            let guarded = Zeroizing::new(env_token);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
        self.auth_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(|token| Zeroizing::new(token.to_owned()))
    }

    /// Resolves the effective read-only telemetry bearer token from `SILKGATE_METRICS_TOKEN` or
    /// `admin.metrics_token` inside a zeroizing guard.
    #[must_use]
    pub fn effective_metrics_token(&self) -> Option<Zeroizing<String>> {
        if let Ok(env_token) = std::env::var("SILKGATE_METRICS_TOKEN") {
            let guarded = Zeroizing::new(env_token);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
        self.metrics_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(|token| Zeroizing::new(token.to_owned()))
    }
}

/// Authoritative runtime configuration snapshot swapped atomically via `ArcSwap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilkGateConfig {
    /// Listener and upstream target settings.
    #[serde(default)]
    pub server: ServerConfig,
    /// Optional standalone HTTPS certificate settings.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Embedded Web Admin control-plane settings.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Stateless AEAD pass cookie, challenge, and IP access-list security settings.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Optional visitor challenge & block-page support email and legal (`Impressum`) links.
    #[serde(default)]
    pub challenge: ChallengePageConfig,
    /// Five-category crawler policy rules.
    #[serde(default)]
    pub bots: BotsConfig,
    /// Offline ASN / `GeoIP` database paths and cloud-datacenter escalation policy.
    #[serde(default)]
    pub geoip: GeoIpConfig,
    /// Experimental opt-in Origin-Aware Auto-Gearbox configuration (`enabled = false` by default).
    #[serde(default)]
    pub gearbox: GearboxConfig,
    /// Opt-in non-blocking `JSONL` security and verification event stream settings (`event_log = "off"` by default).
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Opt-in cold-path anomaly webhook alert settings (`enabled = false` by default).
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// Optional multi-domain virtual-host origin and SNI TLS mappings (`[[sites]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteConfig>,
    /// Ordered route protection rules evaluated first-match-wins.
    #[serde(default = "default_routes")]
    pub routes: Vec<RouteRule>,
}

impl Default for SilkGateConfig {
    fn default() -> Self {
        Self::default_local()
    }
}

impl SilkGateConfig {
    /// Safe localhost-bound default configuration (`127.0.0.1:8080` proxy with secret sub-path Web Admin).
    #[must_use]
    pub fn default_local() -> Self {
        Self {
            server: ServerConfig::default(),
            tls: TlsConfig::default(),
            admin: AdminConfig::default(),
            security: SecurityConfig::default(),
            challenge: ChallengePageConfig::default(),
            bots: BotsConfig::default(),
            geoip: GeoIpConfig::default(),
            gearbox: GearboxConfig::default(),
            logging: LoggingConfig::default(),
            alerts: AlertsConfig::default(),
            sites: Vec::new(),
            routes: default_routes(),
        }
    }

    /// Parses and semantically validates a `silkgate.toml` string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if TOML syntax is malformed or semantic constraints fail.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(raw)?;
        config.validate()?;
        config.rebuild_compiled_indexes();
        Ok(config)
    }

    /// Rebuilds all derived in-memory `O(log N)` lookup indexes and canonicalizes host patterns after parsing or mutation.
    pub fn rebuild_compiled_indexes(&mut self) {
        self.security.rebuild_ip_sets();
        self.geoip.canonicalize_lists();
        let mut clean_acme_domains = Vec::with_capacity(self.tls.acme_domains.len());
        for raw in &self.tls.acme_domains {
            if let Ok(canonical) = crate::core::acme_domain::canonicalize_acme_domain(raw) {
                if !clean_acme_domains.contains(&canonical) {
                    clean_acme_domains.push(canonical);
                }
            } else {
                clean_acme_domains.push(raw.trim().to_owned());
            }
        }
        self.tls.acme_domains = clean_acme_domains;
        for site in &mut self.sites {
            if let Ok(canonical) = crate::core::route_policy::canonicalize_host_pattern(&site.host)
            {
                site.host = canonical;
            }
        }
        for rule in &mut self.routes {
            if let Some(raw_host) = &rule.host
                && let Ok(canonical) =
                    crate::core::route_policy::canonicalize_host_pattern(raw_host)
            {
                rule.host = Some(canonical);
            }
        }
    }

    /// Reads, parses, and validates a `silkgate.toml` file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on filesystem read error, invalid TOML, or validation failure.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Reads `silkgate.toml` from disk, applies container/CLI environment overrides (`SILKGATE_BIND`,
    /// `SILKGATE_TARGET`, `SILKGATE_BYPASS_TOKEN`, `SILKGATE_EVENT_LOG`), and enforces full semantic validation.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on filesystem read error, invalid TOML, or validation failure.
    pub fn from_file_with_env(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut config: Self = toml::from_str(&raw)?;
        config.apply_env_overrides();
        config.validate()?;
        config.rebuild_compiled_indexes();
        Ok(config)
    }

    /// Builds a zero-config default snapshot with supported `SILKGATE_*` runtime environment
    /// overrides applied and validated.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if an environment override fails semantic validation.
    pub fn default_local_with_env() -> Result<Self, ConfigError> {
        let mut config = Self::default_local();
        config.apply_env_overrides();
        config.validate()?;
        config.rebuild_compiled_indexes();
        Ok(config)
    }

    /// Applies optional 12-factor container environment variable overrides (`SILKGATE_BIND`,
    /// `SILKGATE_TARGET`, `SILKGATE_BYPASS_TOKEN`, `SILKGATE_EVENT_LOG`) when set and non-empty.
    pub fn apply_env_overrides(&mut self) {
        if let Ok(bind_override) = std::env::var("SILKGATE_BIND") {
            let trimmed = bind_override.trim();
            if !trimmed.is_empty() {
                trimmed.clone_into(&mut self.server.bind);
            }
        }
        if let Ok(target_override) = std::env::var("SILKGATE_TARGET") {
            let trimmed = target_override.trim();
            if !trimmed.is_empty() {
                trimmed.clone_into(&mut self.server.target);
            }
        }
        if let Ok(bypass_override) = std::env::var("SILKGATE_BYPASS_TOKEN") {
            let guarded = Zeroizing::new(bypass_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.security.bypass_token = Some(trimmed.to_owned());
            }
        }
        if let Ok(event_log_override) = std::env::var("SILKGATE_EVENT_LOG")
            && let Some(parsed_mode) = EventLogMode::parse_flexible(&event_log_override)
        {
            self.logging.event_log = parsed_mode;
        }
        if let Ok(scope_override) = std::env::var("SILKGATE_LOG_SCOPE")
            && let Some(parsed_scope) = LogScope::parse_flexible(&scope_override)
        {
            self.logging.scope = parsed_scope;
        }
        if let Ok(detail_override) = std::env::var("SILKGATE_LOG_DETAIL")
            && let Some(parsed_detail) = LogDetail::parse_flexible(&detail_override)
        {
            self.logging.detail = parsed_detail;
        }
        if let Ok(auto_inject_override) = std::env::var("SILKGATE_AUTO_INJECT_SDK") {
            let normalized = auto_inject_override.trim();
            if normalized.eq_ignore_ascii_case("true") || normalized == "1" {
                self.security.auto_inject_sdk = true;
            } else if normalized.eq_ignore_ascii_case("false") || normalized == "0" {
                self.security.auto_inject_sdk = false;
            }
        }
        if let Ok(trust_cf_override) = std::env::var("SILKGATE_TRUST_CLOUDFLARE_IPS") {
            let normalized = trust_cf_override.trim();
            if normalized.eq_ignore_ascii_case("true") || normalized == "1" {
                self.server.trust_cloudflare_ips = true;
            } else if normalized.eq_ignore_ascii_case("false") || normalized == "0" {
                self.server.trust_cloudflare_ips = false;
            }
        }
        if let Ok(alerts_enabled_override) = std::env::var("SILKGATE_ALERTS_ENABLED") {
            let normalized = alerts_enabled_override.trim();
            if normalized.eq_ignore_ascii_case("true") || normalized == "1" {
                self.alerts.enabled = true;
            } else if normalized.eq_ignore_ascii_case("false") || normalized == "0" {
                self.alerts.enabled = false;
            }
        }
        if let Ok(alert_url_override) = std::env::var("SILKGATE_ALERT_WEBHOOK_URL") {
            let guarded = Zeroizing::new(alert_url_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.alerts.webhook_url = Some(trimmed.to_owned());
            }
        }
        if let Ok(alert_secret_override) = std::env::var("SILKGATE_ALERT_SECRET") {
            let guarded = Zeroizing::new(alert_secret_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.alerts.secret = Some(trimmed.to_owned());
            }
        }
    }

    /// Resolves the first matching [`ResolvedRoutePolicy`] for `request_path` without a `Host` filter.
    #[must_use]
    pub fn match_route(&self, request_path: &str) -> ResolvedRoutePolicy {
        self.match_route_for_host(None, request_path)
    }

    /// Resolves the first matching [`ResolvedRoutePolicy`] for `(raw_request_host, request_path)`
    /// (defaulting to [`GateLevel::Silent`]).
    #[must_use]
    pub fn match_route_for_host(
        &self,
        raw_request_host: Option<&str>,
        request_path: &str,
    ) -> ResolvedRoutePolicy {
        let normalized_host =
            raw_request_host.and_then(crate::core::route_policy::normalize_request_host);
        let canonical = crate::core::bots::canonicalize_policy_path(request_path);
        for (index, rule) in self.routes.iter().enumerate() {
            if rule.matches_host_and_canonical_path(normalized_host.as_deref(), &canonical) {
                return ResolvedRoutePolicy {
                    route_index: u16::try_from(index).unwrap_or(u16::MAX - 1),
                    level: GateLevel::from(rule.level),
                    is_catch_all: rule.pattern == "/*",
                    session_rpm: rule.session_rpm,
                    require_dynamic_sig: rule.require_dynamic_sig,
                };
            }
        }
        ResolvedRoutePolicy {
            route_index: u16::MAX,
            level: GateLevel::Silent,
            is_catch_all: true,
            session_rpm: None,
            require_dynamic_sig: false,
        }
    }

    /// Resolves the first matching [`GateLevel`] for `request_path` (defaulting to [`GateLevel::Silent`]).
    #[must_use]
    pub fn resolve_route_level(&self, request_path: &str) -> GateLevel {
        self.match_route(request_path).level
    }

    /// Resolves the first matching [`GateLevel`] for `(raw_request_host, request_path)`.
    #[must_use]
    pub fn resolve_route_level_for_host(
        &self,
        raw_request_host: Option<&str>,
        request_path: &str,
    ) -> GateLevel {
        self.match_route_for_host(raw_request_host, request_path)
            .level
    }

    /// Returns `true` if `peer_ip` is loopback or falls within `server.trusted_proxies`.
    #[must_use]
    pub fn is_trusted_proxy_ip(&self, peer_ip: IpAddr) -> bool {
        if peer_ip.is_loopback() {
            return true;
        }
        self.is_external_trusted_proxy_ip(peer_ip)
    }

    /// Returns `true` if `peer_ip` is a non-loopback address explicitly listed in `server.trusted_proxies`.
    #[must_use]
    pub fn is_external_trusted_proxy_ip(&self, peer_ip: IpAddr) -> bool {
        if peer_ip.is_loopback() {
            return false;
        }
        self.server
            .trusted_proxies
            .iter()
            .any(|network| network.contains(&peer_ip))
    }

    /// Returns `true` if `server.trust_cloudflare_ips` is enabled and `peer_ip` matches the embedded
    /// official Cloudflare IPv4/IPv6 origin-pull CIDR snapshot.
    #[must_use]
    pub fn is_cloudflare_proxy_ip(&self, peer_ip: IpAddr) -> bool {
        !peer_ip.is_loopback()
            && self.server.trust_cloudflare_ips
            && crate::core::cdn_cidrs::cloudflare_builtin_ip_set().contains(peer_ip)
    }

    /// Public proxy bind address shorthand.
    #[must_use]
    pub fn bind_addr(&self) -> &str {
        &self.server.bind
    }

    /// Upstream target URL shorthand.
    #[must_use]
    pub fn upstream_target(&self) -> &str {
        &self.server.target
    }

    /// Configured UI locale shorthand.
    #[must_use]
    pub const fn default_locale(&self) -> UiLocale {
        self.admin.default_locale
    }

    /// Persisted `MASTER_SECRET` path shorthand.
    #[must_use]
    pub fn master_secret_file(&self) -> &Path {
        &self.security.master_secret_file
    }

    /// Resolves the `0600` hashed `sgadmin` credentials & random sub-path file location,
    /// defaulting to `admin.cred` next to `security.master_secret_file`.
    #[must_use]
    pub fn admin_credentials_file(&self) -> PathBuf {
        if let Some(explicit) = &self.admin.credentials_file {
            return explicit.clone();
        }
        match self.security.master_secret_file.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("admin.cred"),
            _ => PathBuf::from("./data/admin.cred"),
        }
    }

    /// Returns `true` when the configuration embeds any non-empty bearer, bypass, or webhook secret.
    #[must_use]
    pub fn contains_inline_secrets(&self) -> bool {
        let has_non_empty = |opt: Option<&str>| opt.is_some_and(|val| !val.trim().is_empty());
        has_non_empty(self.admin.auth_token.as_deref())
            || has_non_empty(self.admin.metrics_token.as_deref())
            || has_non_empty(self.security.bypass_token.as_deref())
            || has_non_empty(self.alerts.webhook_url.as_deref())
            || has_non_empty(self.alerts.secret.as_deref())
    }

    /// Resolves the `0600` bounded cold-path cumulative telemetry snapshot file location,
    /// defaulting to `telemetry.json` next to `security.master_secret_file`.
    #[must_use]
    pub fn admin_telemetry_file(&self) -> PathBuf {
        if let Some(explicit) = &self.admin.telemetry_file {
            return explicit.clone();
        }
        match self.security.master_secret_file.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("telemetry.json"),
            _ => PathBuf::from("./data/telemetry.json"),
        }
    }
}

const fn default_true() -> bool {
    true
}
