//! Embedded zero-DB Web Admin control-plane mounted exclusively under the gateway's secret random
//! sub-path (`/<18-char-slug>/`), `sgadmin` salted-hash credentials, and i18n metadata.

mod alerts_api;
pub mod api;
mod audit_log_api;
mod audit_log_export;
mod audit_log_query;
mod audit_log_scanner;
pub mod auth_api;
mod auth_guard;
mod config_view;
mod credential_file;
pub mod credentials;
mod credentials_auth;
mod origin_discovery;
mod session_crypto;
pub mod telemetry_store;
mod toml_api;
mod ui_assets;

#[cfg(test)]
mod tests_admin;
#[cfg(test)]
mod tests_admin_api;
#[cfg(test)]
mod tests_admin_hardening;

pub(crate) use self::ui_assets::stamp_admin_headers_on_map;
use crate::config::UiLocale;

/// Supported locale identifiers served by the embedded Web Admin UI.
pub const SUPPORTED_UI_LOCALES: &[(&str, UiLocale)] =
    &[("en", UiLocale::En), ("zh-CN", UiLocale::ZhCn)];
