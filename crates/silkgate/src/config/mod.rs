//! Configuration parsing, `MASTER_SECRET` persistence, and lock-free `ArcSwap` hot-reload store.

pub mod alerts;
pub mod alerts_email;
pub mod alerts_rules;
pub(crate) mod atomic_fs;
pub mod bot_feeds;
pub mod challenge;
pub mod gearbox;
pub mod geoip;
pub mod logging;
pub mod raw_toml;
pub mod routes;
pub mod schema;
pub mod secret;
pub mod security;
pub mod server;
pub mod sites;
pub mod store;
mod store_geoip;
mod toml_patch;
mod toml_patch_alerts;
pub(crate) mod validate;

pub use alerts::{AlertsConfig, AlertsPolicyPatch, CustomAlertRuleConfig};
pub use alerts_email::{EmailAlertConfig, EmailAlertPolicyPatch};
pub use bot_feeds::{BUILTIN_OFFICIAL_BOT_FEEDS, RemoteBotFeedConfig};
pub use challenge::ChallengePageConfig;
pub use gearbox::GearboxConfig;
pub use geoip::{AsnRuleMode, CountryRuleMode, GeoIpConfig, GeoIpPolicyPatch};
pub use logging::{EventLogMode, LogDetail, LogScope, LoggingConfig, LoggingPolicyPatch};
pub use raw_toml::{REDACTED_TOML_SECRET, TomlValidationSummary};
pub use schema::{
    AdminConfig, BotPolicyAction, BotsConfig, ConfigError, IpRuleMode, ProtectionMode,
    ResolvedRoutePolicy, RouteGateLevel, RouteRule, SecurityConfig, ServerConfig, SilkGateConfig,
    TlsConfig, UiLocale, parse_flexible_ip_net,
};
pub use secret::{MASTER_SECRET_LEN, MasterSecret};
pub use security::{BYPASS_TOKEN_HEADER, MAX_BYPASS_TOKEN_LEN, MIN_BYPASS_TOKEN_LEN};
pub use server::{TlsPolicyPatch, UpstreamTarget};
pub use sites::{ResolvedUpstreamOrigin, SiteConfig};
pub use store::{AdminConfigPatch, ConfigStore};

#[cfg(test)]
mod tests_config;
#[cfg(test)]
mod tests_country_config;
#[cfg(test)]
mod tests_coverage;
#[cfg(test)]
mod tests_sites;
