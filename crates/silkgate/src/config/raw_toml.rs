//! Raw `silkgate.toml` redaction, syntax/semantic preflight validation, and atomic hot-reload
//! support for the embedded Web Admin Configuration Studio.

use std::sync::Arc;

use serde::Serialize;
use toml_edit::{DocumentMut, Item, value};
use zeroize::Zeroizing;

use super::schema::{ConfigError, ProtectionMode, SilkGateConfig};
use super::store::{ConfigStore, set_table_item};

/// Placeholder substituted for non-empty `admin.auth_token`, `admin.metrics_token`, and
/// `security.bypass_token` values when exporting `silkgate.toml` over the Web Admin API, and
/// transparently restored upon validation or save.
pub const REDACTED_TOML_SECRET: &str = "***REDACTED***";

/// Structured summary returned when a candidate `silkgate.toml` document passes syntax, semantic,
/// and hot-reload safety checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TomlValidationSummary {
    /// Parsed upstream origin target (`server.target`).
    pub upstream_target: String,
    /// Parsed global enforcement posture (`"enforce" | "observe"`).
    pub protection_mode: ProtectionMode,
    /// Number of configured multi-domain `[[sites]]` virtual hosts.
    pub sites_count: usize,
    /// Total number of ordered `[[routes]]` rules.
    pub routes_count: usize,
    /// Number of `[[routes]]` rules enforcing `X-Silkgate-Sig` dynamic API signatures.
    pub dynamic_sig_routes_count: usize,
    /// Number of allowlisted client IP / CIDR entries (`security.allow_ips`).
    pub allow_ips_count: usize,
    /// Number of blocklisted client IP / CIDR entries (`security.deny_ips`).
    pub deny_ips_count: usize,
}

impl From<&SilkGateConfig> for TomlValidationSummary {
    fn from(config: &SilkGateConfig) -> Self {
        let dynamic_sig_routes_count = config
            .routes
            .iter()
            .filter(|rule| rule.require_dynamic_sig)
            .count();
        Self {
            upstream_target: config.server.target.clone(),
            protection_mode: config.security.protection_mode,
            sites_count: config.sites.len(),
            routes_count: config.routes.len(),
            dynamic_sig_routes_count,
            allow_ips_count: config.security.allow_ips.len(),
            deny_ips_count: config.security.deny_ips.len(),
        }
    }
}

impl ConfigStore {
    /// Exports the current `silkgate.toml` text (preserving manual comments) with `admin.auth_token`,
    /// `admin.metrics_token`, and `security.bypass_token` redacted so secret tokens never traverse
    /// control-plane read responses.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if reading or parsing the active TOML representation fails.
    pub fn export_redacted_toml(&self) -> Result<String, ConfigError> {
        let raw_toml = Zeroizing::new(self.read_current_toml_text()?);
        let mut document: DocumentMut = raw_toml.parse()?;
        redact_section_secret(&mut document, "admin", "auth_token");
        redact_section_secret(&mut document, "admin", "metrics_token");
        redact_section_secret(&mut document, "security", "bypass_token");
        Ok(document.to_string())
    }

    /// Parses and validates a candidate `silkgate.toml` string against all schema rules and
    /// HTTP hot-reload safety guards without mutating active state or disk files.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] describing the exact syntax, semantic, or hot-reload immutability failure.
    pub fn validate_raw_toml(&self, raw_toml: &str) -> Result<TomlValidationSummary, ConfigError> {
        let current = self.active.load_full();
        let (_rendered, candidate) =
            prepare_candidate_from_raw_toml(raw_toml, &current, self.honor_env_overrides)?;
        Ok(TomlValidationSummary::from(&candidate))
    }

    /// Validates, atomically persists (preserving comments), and hot-swaps a full `silkgate.toml`
    /// document submitted from the Web Admin Configuration Studio.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves both active state and disk untouched if parsing, validation,
    /// startup-binding immutability guards, or atomic persistence fail.
    pub fn apply_raw_toml(&self, raw_toml: &str) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let _guard = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let current = self.active.load_full();
        let (rendered, candidate) =
            prepare_candidate_from_raw_toml(raw_toml, &current, self.honor_env_overrides)?;
        let contains_secrets = candidate.contains_inline_secrets();
        let validated = Arc::new(candidate);
        self.persist_toml_if_backed(&rendered, contains_secrets)?;
        self.publish_validated(Arc::clone(&validated));
        Ok(validated)
    }
}

fn prepare_candidate_from_raw_toml(
    raw_toml: &str,
    current: &SilkGateConfig,
    honor_env_overrides: bool,
) -> Result<(Zeroizing<String>, SilkGateConfig), ConfigError> {
    let mut document: DocumentMut = raw_toml.parse()?;
    restore_redacted_admin_tokens(&mut document, current);
    restore_redacted_bypass_token(&mut document, current);

    let rendered = Zeroizing::new(document.to_string());
    let mut candidate: SilkGateConfig = toml::from_str(&rendered)?;
    if honor_env_overrides {
        candidate.apply_env_overrides();
    }
    ensure_http_hot_reload_safe(current, &candidate)?;
    candidate.validate()?;
    candidate.rebuild_compiled_indexes();
    Ok((rendered, candidate))
}

fn redact_section_secret(document: &mut DocumentMut, section: &str, secret_key: &str) {
    match document.get_mut(section) {
        Some(Item::Table(table))
            if table
                .get(secret_key)
                .and_then(Item::as_str)
                .is_some_and(|token| !token.trim().is_empty()) =>
        {
            set_table_item(table, secret_key, value(REDACTED_TOML_SECRET));
        }
        Some(Item::Value(toml_edit::Value::InlineTable(inline)))
            if inline
                .get(secret_key)
                .and_then(toml_edit::Value::as_str)
                .is_some_and(|token| !token.trim().is_empty()) =>
        {
            inline.insert(secret_key, toml_edit::Value::from(REDACTED_TOML_SECRET));
        }
        _ => {}
    }
}

fn restore_section_secret(
    document: &mut DocumentMut,
    section: &str,
    key: &str,
    existing: Option<&str>,
) {
    match document.get_mut(section) {
        Some(Item::Table(table)) => {
            let is_redacted = table
                .get(key)
                .and_then(Item::as_str)
                .is_some_and(|token| token.trim() == REDACTED_TOML_SECRET);
            if !is_redacted {
                return;
            }
            if let Some(existing_token) = existing {
                set_table_item(table, key, value(existing_token));
            } else {
                table.remove(key);
            }
        }
        Some(Item::Value(toml_edit::Value::InlineTable(inline))) => {
            let is_redacted = inline
                .get(key)
                .and_then(toml_edit::Value::as_str)
                .is_some_and(|token| token.trim() == REDACTED_TOML_SECRET);
            if !is_redacted {
                return;
            }
            if let Some(existing_token) = existing {
                inline.insert(key, toml_edit::Value::from(existing_token));
            } else {
                let _ = inline.remove(key);
            }
        }
        _ => {}
    }
}

fn restore_redacted_admin_tokens(document: &mut DocumentMut, current: &SilkGateConfig) {
    restore_section_secret(
        document,
        "admin",
        "auth_token",
        current.admin.auth_token.as_deref(),
    );
    restore_section_secret(
        document,
        "admin",
        "metrics_token",
        current.admin.metrics_token.as_deref(),
    );
}

fn restore_redacted_bypass_token(document: &mut DocumentMut, current: &SilkGateConfig) {
    restore_section_secret(
        document,
        "security",
        "bypass_token",
        current.security.bypass_token.as_deref(),
    );
}

pub(super) fn ensure_http_hot_reload_safe(
    current: &SilkGateConfig,
    candidate: &SilkGateConfig,
) -> Result<(), ConfigError> {
    if candidate.server.bind != current.server.bind {
        return Err(immutable_field_error("server.bind"));
    }
    if candidate.server.unix_socket != current.server.unix_socket {
        return Err(immutable_field_error("server.unix_socket"));
    }
    if candidate.server.target != current.server.target {
        return Err(immutable_field_error("server.target"));
    }
    if candidate.server.preserve_host != current.server.preserve_host {
        return Err(immutable_field_error("server.preserve_host"));
    }
    if candidate.server.target_host != current.server.target_host {
        return Err(immutable_field_error("server.target_host"));
    }
    if candidate.server.target_sni != current.server.target_sni {
        return Err(immutable_field_error("server.target_sni"));
    }
    if candidate.server.target_ca_cert_file != current.server.target_ca_cert_file {
        return Err(immutable_field_error("server.target_ca_cert_file"));
    }
    if candidate.server.target_insecure_skip_verify != current.server.target_insecure_skip_verify {
        return Err(immutable_field_error("server.target_insecure_skip_verify"));
    }
    if candidate.tls != current.tls {
        return Err(immutable_field_error("tls"));
    }
    if candidate.sites != current.sites {
        return Err(immutable_field_error("sites"));
    }
    if candidate.admin.enabled != current.admin.enabled {
        return Err(immutable_field_error("admin.enabled"));
    }
    if candidate.admin.credentials_file != current.admin.credentials_file {
        return Err(immutable_field_error("admin.credentials_file"));
    }
    if candidate.admin.telemetry_file != current.admin.telemetry_file {
        return Err(immutable_field_error("admin.telemetry_file"));
    }
    if candidate.admin.auth_token != current.admin.auth_token {
        return Err(immutable_field_error("admin.auth_token"));
    }
    if candidate.admin.metrics_token != current.admin.metrics_token {
        return Err(immutable_field_error("admin.metrics_token"));
    }
    if candidate.security.master_secret_file != current.security.master_secret_file {
        return Err(immutable_field_error("security.master_secret_file"));
    }
    if candidate.geoip.asn_db_file != current.geoip.asn_db_file {
        return Err(immutable_field_error("geoip.asn_db_file"));
    }
    if candidate.geoip.country_db_file != current.geoip.country_db_file {
        return Err(immutable_field_error("geoip.country_db_file"));
    }
    if candidate.bots.feeds_cache_file != current.bots.feeds_cache_file {
        return Err(immutable_field_error("bots.feeds_cache_file"));
    }
    if candidate.logging.file != current.logging.file {
        return Err(immutable_field_error("logging.file"));
    }
    Ok(())
}

fn immutable_field_error(field_name: &str) -> ConfigError {
    ConfigError::Validation(format!(
        "`{field_name}` is a startup listener, credential, or local file path setting; edit `silkgate.toml` on disk and restart or send SIGHUP"
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::REDACTED_TOML_SECRET;
    use crate::config::{BotPolicyAction, ConfigStore, ProtectionMode, SilkGateConfig};

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("silkgate-{label}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn raw_toml_export_redacts_token_and_apply_preserves_comments_and_secret() {
        let dir = unique_temp_dir("raw-toml");
        let _ = fs::create_dir_all(&dir);
        let cfg_path = dir.join("silkgate.toml");

        let initial = "\
# Preserved operator note
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[admin]
enabled = true
auth_token = \"sg_top_secret_bearer_token\"

[security]
protection_mode = \"enforce\"

[bots]
ai_training = \"deny\"
";
        assert!(fs::write(&cfg_path, initial).is_ok());
        let Ok(store) = ConfigStore::from_file(cfg_path.clone()) else {
            return;
        };

        let exported = store.export_redacted_toml().unwrap_or_default();
        assert!(exported.contains(REDACTED_TOML_SECRET));
        assert!(!exported.contains("sg_top_secret_bearer_token"));
        assert!(exported.contains("# Preserved operator note"));

        let edited = exported
            .replace(
                "protection_mode = \"enforce\"",
                "protection_mode = \"observe\"",
            )
            .replace("ai_training = \"deny\"", "ai_training = \"challenge\"");

        let summary = store.validate_raw_toml(&edited);
        assert!(summary.is_ok(), "expected valid summary, got {summary:?}");
        if let Ok(sum) = summary {
            assert_eq!(sum.protection_mode, ProtectionMode::Observe);
            assert_eq!(sum.upstream_target, "http://127.0.0.1:3000");
        }

        let applied = store.apply_raw_toml(&edited);
        assert!(applied.is_ok(), "apply_raw_toml failed: {applied:?}");
        assert_eq!(
            store.load().security.protection_mode,
            ProtectionMode::Observe
        );
        assert_eq!(store.load().bots.ai_training, BotPolicyAction::Challenge);
        assert_eq!(store.load().server.target, "http://127.0.0.1:3000");
        assert_eq!(
            store.load().admin.auth_token.as_deref(),
            Some("sg_top_secret_bearer_token")
        );

        let on_disk = fs::read_to_string(&cfg_path).unwrap_or_default();
        assert!(on_disk.contains("# Preserved operator note"));
        assert!(on_disk.contains("sg_top_secret_bearer_token"));
        assert!(!on_disk.contains(REDACTED_TOML_SECRET));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_toml_rejects_startup_listener_and_filesystem_path_mutations() {
        let Ok(store) = ConfigStore::in_memory(SilkGateConfig::default_local()) else {
            return;
        };

        let forbidden_edits = [
            "[server]\nbind = \"0.0.0.0:8080\"\n",
            "[server]\nunix_socket = \"/tmp/sg.sock\"\n",
            "[server]\ntarget = \"http://169.254.169.254\"\n",
            "[server]\ntarget = \"unix:///tmp/origin.sock\"\n",
            "[server]\ntarget_insecure_skip_verify = true\n",
            "[server]\ntrusted_proxies = [\"0.0.0.0/0\"]\n",
            "[admin]\nenabled = false\n",
            "[admin]\nauth_token = \"sg_injected_admin_bearer_token_2026\"\n",
            "[admin]\nmetrics_token = \"sg_injected_metrics_bearer_token_2026\"\n",
            "[security]\nmaster_secret_file = \"/etc/passwd\"\n",
            "[geoip]\nasn_db_file = \"/etc/hosts\"\n",
            "[geoip]\ncountry_db_file = \"/etc/hosts\"\n",
            "[bots]\nfeeds_cache_file = \"/tmp/hijack.json\"\n",
            "[[sites]]\nhost = \"evil.example.com\"\ntarget = \"http://169.254.169.254\"\n",
        ];

        for bad_doc in forbidden_edits {
            assert!(
                store.validate_raw_toml(bad_doc).is_err(),
                "expected immutability error for:\n{bad_doc}"
            );
            assert!(
                store.apply_raw_toml(bad_doc).is_err(),
                "expected apply_raw_toml rejection for:\n{bad_doc}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_persistence_preserves_0600_and_0640_modes_and_strips_world_read_when_secrets_exist() {
        use crate::config::AdminConfigPatch;
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir("atomic-toml-perms");
        let _ = fs::create_dir_all(&dir);

        // Case 1: 0600 `silkgate.toml` without inline secrets remains strictly 0600 after patch:
        let p600 = dir.join("strict600.toml");
        assert!(
            fs::write(
                &p600,
                "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n"
            )
            .is_ok()
        );
        assert!(fs::set_permissions(&p600, fs::Permissions::from_mode(0o600)).is_ok());
        if let Ok(store) = ConfigStore::from_file(p600.clone()) {
            assert!(
                store
                    .apply_admin_patch(&AdminConfigPatch {
                        protection_mode: Some(ProtectionMode::Observe),
                        ..AdminConfigPatch::default()
                    })
                    .is_ok()
            );
            let mode = fs::metadata(&p600).map_or(0, |m| m.permissions().mode() & 0o777);
            assert_eq!(mode, 0o600);
        }

        // Case 2: 0640 `systemd`-managed `silkgate.toml` with `metrics_token` preserves 0640 and redacts/restores `metrics_token`:
        let p640 = dir.join("systemd640.toml");
        assert!(
            fs::write(
                &p640,
                "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n\n[admin]\nmetrics_token = \"sg_metrics_readonly_token_2026\"\n"
            )
            .is_ok()
        );
        assert!(fs::set_permissions(&p640, fs::Permissions::from_mode(0o640)).is_ok());
        if let Ok(store) = ConfigStore::from_file(p640.clone()) {
            let redacted = store.export_redacted_toml().unwrap_or_default();
            assert!(!redacted.contains("sg_metrics_readonly_token_2026"));
            assert!(redacted.contains(REDACTED_TOML_SECRET));
            assert!(store.apply_raw_toml(&redacted).is_ok());
            assert_eq!(
                store.load().admin.metrics_token.as_deref(),
                Some("sg_metrics_readonly_token_2026")
            );
            let mode = fs::metadata(&p640).map_or(0, |m| m.permissions().mode() & 0o777);
            assert_eq!(mode, 0o640);
        }

        // Case 3: 0644 world-readable `silkgate.toml` strips world bits (`0644 -> 0640`) as soon as `bypass_token` is added:
        let p644 = dir.join("world644.toml");
        assert!(
            fs::write(
                &p644,
                "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n"
            )
            .is_ok()
        );
        assert!(fs::set_permissions(&p644, fs::Permissions::from_mode(0o644)).is_ok());
        if let Ok(store) = ConfigStore::from_file(p644.clone()) {
            assert!(
                store
                    .apply_admin_patch(&AdminConfigPatch {
                        bypass_token: Some(String::from("sg_bypass_secret_token_2026_ok")),
                        ..AdminConfigPatch::default()
                    })
                    .is_ok()
            );
            let mode = fs::metadata(&p644).map_or(0, |m| m.permissions().mode() & 0o777);
            assert_eq!(mode, 0o640);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_toml_tables_preserve_siblings_redact_secrets_and_check_immutability_before_disk_io()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use crate::config::AdminConfigPatch;

        let dir = unique_temp_dir("inline-toml-tables");
        fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("inline.toml");

        let inline_doc = "\
server = { bind = \"127.0.0.1:8080\", target = \"http://127.0.0.1:3000\", trusted_proxies = [\"10.0.0.0/8\"] }
admin = { enabled = true, auth_token = \"sg_inline_admin_secret_token_2026\" }
security = { protection_mode = \"enforce\", cookie_ttl_secs = 7200, bypass_token = \"sg_inline_bypass_secret_token_2026\" }
";
        fs::write(&cfg_path, inline_doc)?;
        let store = ConfigStore::from_file(cfg_path)?;

        // L1: Export redacts inline `admin.auth_token` and `security.bypass_token`:
        let exported = store.export_redacted_toml()?;
        assert!(!exported.contains("sg_inline_admin_secret_token_2026"));
        assert!(!exported.contains("sg_inline_bypass_secret_token_2026"));
        assert!(exported.contains(REDACTED_TOML_SECRET));

        // M2: Visual `apply_admin_patch` preserves sibling settings inside inline tables:
        store.apply_admin_patch(&AdminConfigPatch {
            protection_mode: Some(ProtectionMode::Observe),
            ..AdminConfigPatch::default()
        })?;
        let reloaded = store.load();
        assert_eq!(reloaded.security.protection_mode, ProtectionMode::Observe);
        assert_eq!(reloaded.security.cookie_ttl_secs, 7200);
        assert_eq!(reloaded.server.trusted_proxies, vec!["10.0.0.0/8".parse()?]);
        assert_eq!(
            reloaded.admin.auth_token.as_deref(),
            Some("sg_inline_admin_secret_token_2026")
        );
        assert_eq!(
            reloaded.security.bypass_token.as_deref(),
            Some("sg_inline_bypass_secret_token_2026")
        );

        // L2: Forbidden `server.target_ca_cert_file` mutation fails with immutability error BEFORE opening disk path:
        let ca_err = store
            .validate_raw_toml(
                "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\ntarget_ca_cert_file = \"/dev/null/forbidden_ca.pem\"\n",
            )
            .err()
            .map(|err| err.to_string())
            .unwrap_or_default();
        assert!(
            ca_err.contains("`server.target_ca_cert_file` is a startup listener"),
            "expected immutability error before reading CA file, got: {ca_err}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
