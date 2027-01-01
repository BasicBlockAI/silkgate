//! Pure deterministic domain layer (`0` network or OS socket imports).

pub mod acme_domain;
pub mod agent_readiness;
pub mod alerts;
mod alerts_checks;
pub mod alerts_email;
pub mod alerts_format;
mod alerts_render;
mod alerts_signal_ring;
pub mod alerts_signals;
pub mod alerts_types;
mod alerts_url;
pub mod api_shield;
pub mod api_ticket;
pub mod asn;
pub mod bot_feeds;
pub mod bot_policy;
pub mod bots;
pub mod cdn_cidrs;
pub mod challenge;
mod challenge_physics;
mod challenge_token;
pub mod cookie;
mod cookie_domain;
pub mod country;
pub mod diagnostics;
pub(crate) mod epoch_cache;
mod exemptions;
pub mod gearbox;
mod gearbox_types;
pub mod metrics;
pub mod metrics_lifecycle;
pub mod metrics_persist;
mod metrics_trend_ring;
pub mod metrics_trends;
mod metrics_types;
mod prometheus;
pub mod route_policy;
pub mod sdk_html_scan;
pub mod secret;
pub mod session_rate;

#[cfg(test)]
mod tests_acme;
#[cfg(test)]
mod tests_alerts;
#[cfg(test)]
mod tests_alerts_custom;
#[cfg(test)]
mod tests_alerts_hardening;
#[cfg(test)]
mod tests_api_shield;
#[cfg(test)]
mod tests_api_shield_replay;
#[cfg(test)]
mod tests_bots;
#[cfg(test)]
mod tests_challenge;
#[cfg(test)]
mod tests_checkbox;
#[cfg(test)]
mod tests_core_coverage;
#[cfg(test)]
mod tests_country;
#[cfg(test)]
mod tests_crypto;
#[cfg(test)]
mod tests_gearbox;
#[cfg(test)]
mod tests_metrics_trends;
#[cfg(test)]
mod tests_sdk_cross_origin;
#[cfg(test)]
mod tests_vhost_policy;
