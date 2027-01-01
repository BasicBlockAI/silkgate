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
        redact_section_secret(&mut document, "alerts", "secret");
        redact_nested_section_secret(&mut document, "alerts", "email", "password");
        Ok(document.to_string())
    }

    /// Parses and validates a candidate `silkgate.toml` string against all schema rules and
    /// HTTP hot-reload safety guards without mutating active state or disk files.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] describing the exact syntax, semantic, or hot-reload immutability failure.
    pub fn validate_raw_toml(&self, raw_toml: &str) -> Result<TomlValidationSummary, ConfigError> {
        self.validate_raw_toml_with(raw_toml, |_| Ok(()))
    }

    /// Parses and validates a candidate `silkgate.toml` string with an additional listener preflight
    /// check (such as verifying replacement TLS certificate files on an active HTTPS listener).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] describing the syntax, semantic, listener-binding, or preflight failure.
    pub fn validate_raw_toml_with(
        &self,
        raw_toml: &str,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<(), ConfigError>,
    ) -> Result<TomlValidationSummary, ConfigError> {
        let current = self.active.load_full();
        let disk_baseline = self.load_disk_startup_baseline(&current);
        let (_rendered, candidate) = prepare_candidate_from_raw_toml(
            raw_toml,
            &current,
            &disk_baseline,
            self.honor_env_overrides,
        )?;
        preflight(&candidate)?;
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
        self.apply_raw_toml_with(raw_toml, |_| Ok(()))
            .map(|(cfg, ())| cfg)
    }

    /// Validates, runs `preflight` (such as loading replacement TLS certificates), atomically persists
    /// (preserving comments), and hot-swaps a full `silkgate.toml` document.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves both active state and disk untouched on any error.
    pub fn apply_raw_toml_with<T>(
        &self,
        raw_toml: &str,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
    ) -> Result<(Arc<SilkGateConfig>, T), ConfigError> {
        let mut out_slot: Option<T> = None;
        let validated = self.apply_raw_toml_and_commit(raw_toml, preflight, |_, prepared| {
            out_slot = Some(prepared);
        })?;
        let Some(prepared) = out_slot else {
            return Err(ConfigError::Validation(String::from(
                "missing preflight output after atomic raw TOML commit",
            )));
        };
        Ok((validated, prepared))
    }

    /// Validates, runs `preflight`, atomically persists (preserving comments), and runs `commit`
    /// together with configuration publication under the single store write lock.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves both active state and disk untouched on any error.
    pub fn apply_raw_toml_and_commit<T>(
        &self,
        raw_toml: &str,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
        commit: impl FnOnce(&Arc<SilkGateConfig>, T),
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let _guard = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let current = self.active.load_full();
        let disk_baseline = self.load_disk_startup_baseline(&current);
        let (rendered, candidate) = prepare_candidate_from_raw_toml(
            raw_toml,
            &current,
            &disk_baseline,
            self.honor_env_overrides,
        )?;
        let prepared = preflight(&candidate)?;
        let contains_secrets = candidate.contains_inline_secrets();
        let validated = Arc::new(candidate);
        self.persist_toml_if_backed(&rendered, contains_secrets)?;
        self.publish_validated(Arc::clone(&validated));
        commit(&validated, prepared);
        Ok(validated)
    }

    fn load_disk_startup_baseline(&self, current: &Arc<SilkGateConfig>) -> Arc<SilkGateConfig> {
        let Some(path) = &self.backing_path else {
            return Arc::clone(current);
        };
        let loaded = if self.honor_env_overrides {
            SilkGateConfig::from_file_with_env(path)
        } else {
            SilkGateConfig::from_file(path)
        };
        loaded.map_or_else(|_| Arc::clone(current), Arc::new)
    }
}

fn prepare_candidate_from_raw_toml(
    raw_toml: &str,
    current: &SilkGateConfig,
    startup_baseline: &SilkGateConfig,
    honor_env_overrides: bool,
) -> Result<(Zeroizing<String>, SilkGateConfig), ConfigError> {
    let mut document: DocumentMut = raw_toml.parse()?;
    restore_redacted_admin_tokens(&mut document, current);
    restore_redacted_bypass_token(&mut document, current);
    restore_section_secret(
        &mut document,
        "alerts",
        "secret",
        current.alerts.secret.as_deref(),
    );
    restore_nested_section_secret(
        &mut document,
        "alerts",
        "email",
        "password",
        current.alerts.email.password.as_deref(),
    );

    let rendered = Zeroizing::new(document.to_string());
    let mut candidate: SilkGateConfig = toml::from_str(&rendered)?;
    if honor_env_overrides {
        candidate.apply_env_overrides();
    }
    ensure_http_hot_reload_safe(startup_baseline, &candidate)?;
    let _ = preserve_bound_startup_fields(current, &mut candidate);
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

fn redact_inline_table_secret(inline: &mut toml_edit::InlineTable, secret_key: &str) {
    if inline
        .get(secret_key)
        .and_then(toml_edit::Value::as_str)
        .is_some_and(|token| !token.trim().is_empty())
    {
        inline.insert(secret_key, toml_edit::Value::from(REDACTED_TOML_SECRET));
    }
}

fn restore_inline_table_secret(
    inline: &mut toml_edit::InlineTable,
    key: &str,
    existing: Option<&str>,
) {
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

fn redact_nested_section_secret(
    document: &mut DocumentMut,
    parent: &str,
    child: &str,
    secret_key: &str,
) {
    match document.get_mut(parent) {
        Some(Item::Table(parent_tbl)) => match parent_tbl.get_mut(child) {
            Some(Item::Table(child_tbl))
                if child_tbl
                    .get(secret_key)
                    .and_then(Item::as_str)
                    .is_some_and(|token| !token.trim().is_empty()) =>
            {
                set_table_item(child_tbl, secret_key, value(REDACTED_TOML_SECRET));
            }
            Some(Item::Value(toml_edit::Value::InlineTable(child_inline))) => {
                redact_inline_table_secret(child_inline, secret_key);
            }
            _ => {}
        },
        Some(Item::Value(toml_edit::Value::InlineTable(parent_inline))) => {
            if let Some(toml_edit::Value::InlineTable(child_inline)) = parent_inline.get_mut(child)
            {
                redact_inline_table_secret(child_inline, secret_key);
            }
        }
        _ => {}
    }
}

fn restore_nested_section_secret(
    document: &mut DocumentMut,
    parent: &str,
    child: &str,
    key: &str,
    existing: Option<&str>,
) {
    match document.get_mut(parent) {
        Some(Item::Table(parent_tbl)) => match parent_tbl.get_mut(child) {
            Some(Item::Table(child_tbl)) => {
                let is_redacted = child_tbl
                    .get(key)
                    .and_then(Item::as_str)
                    .is_some_and(|token| token.trim() == REDACTED_TOML_SECRET);
                if !is_redacted {
                    return;
                }
                if let Some(existing_token) = existing {
                    set_table_item(child_tbl, key, value(existing_token));
                } else {
                    child_tbl.remove(key);
                }
            }
            Some(Item::Value(toml_edit::Value::InlineTable(child_inline))) => {
                restore_inline_table_secret(child_inline, key, existing);
            }
            _ => {}
        },
        Some(Item::Value(toml_edit::Value::InlineTable(parent_inline))) => {
            if let Some(toml_edit::Value::InlineTable(child_inline)) = parent_inline.get_mut(child)
            {
                restore_inline_table_secret(child_inline, key, existing);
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

pub(super) fn preserve_bound_startup_fields(
    current: &SilkGateConfig,
    candidate: &mut SilkGateConfig,
) -> Vec<&'static str> {
    let mut deferred = Vec::new();
    if candidate.server.bind != current.server.bind {
        candidate.server.bind.clone_from(&current.server.bind);
        deferred.push("server.bind");
    }
    if candidate.server.unix_socket != current.server.unix_socket {
        candidate
            .server
            .unix_socket
            .clone_from(&current.server.unix_socket);
        deferred.push("server.unix_socket");
    }
    if candidate.admin.enabled != current.admin.enabled {
        candidate.admin.enabled = current.admin.enabled;
        deferred.push("admin.enabled");
    }
    if candidate.admin.credentials_file != current.admin.credentials_file {
        candidate
            .admin
            .credentials_file
            .clone_from(&current.admin.credentials_file);
        deferred.push("admin.credentials_file");
    }
    if candidate.admin.telemetry_file != current.admin.telemetry_file {
        candidate
            .admin
            .telemetry_file
            .clone_from(&current.admin.telemetry_file);
        deferred.push("admin.telemetry_file");
    }
    if candidate.security.master_secret_file != current.security.master_secret_file {
        candidate
            .security
            .master_secret_file
            .clone_from(&current.security.master_secret_file);
        deferred.push("security.master_secret_file");
    }
    deferred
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
    if candidate.admin.enabled != current.admin.enabled {
        return Err(immutable_field_error("admin.enabled"));
    }
    if candidate.admin.credentials_file != current.admin.credentials_file {
        return Err(immutable_field_error("admin.credentials_file"));
    }
    if candidate.admin.telemetry_file != current.admin.telemetry_file {
        return Err(immutable_field_error("admin.telemetry_file"));
    }
    if candidate.security.master_secret_file != current.security.master_secret_file {
        return Err(immutable_field_error("security.master_secret_file"));
    }
    Ok(())
}

fn immutable_field_error(field_name: &str) -> ConfigError {
    ConfigError::Validation(format!(
        "`{field_name}` is a startup listener or bootstrap credential path setting; edit `silkgate.toml` on disk and restart SilkGate"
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
    fn raw_toml_hot_reloads_sites_and_targets_while_rejecting_startup_socket_bindings() {
        let Ok(store) = ConfigStore::in_memory(SilkGateConfig::default_local()) else {
            return;
        };

        let startup_only_edits = [
            "[server]\nbind = \"0.0.0.0:8080\"\n",
            "[server]\nunix_socket = \"/tmp/sg.sock\"\n",
            "[admin]\nenabled = false\n",
            "[admin]\ncredentials_file = \"/tmp/other.cred\"\n",
            "[admin]\ntelemetry_file = \"/tmp/other.json\"\n",
            "[security]\nmaster_secret_file = \"/etc/passwd\"\n",
        ];

        for bad_doc in startup_only_edits {
            assert!(
                store.validate_raw_toml(bad_doc).is_err(),
                "expected startup-only error for:\n{bad_doc}"
            );
            assert!(
                store.apply_raw_toml(bad_doc).is_err(),
                "expected apply_raw_toml rejection for:\n{bad_doc}"
            );
        }

        // Authenticated admin privilege CAN hot-reload `[server].target` and `[[sites]]` directly:
        let multi_site_doc = "\
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3001\"

[[sites]]
host = \"chat.example.com\"
target = \"http://127.0.0.1:8000\"

[[sites]]
host = \"sock.example.com\"
target = \"unix:///tmp/app.sock\"
";
        let summary = store.validate_raw_toml(multi_site_doc);
        assert!(
            summary.is_ok(),
            "expected valid multi-site summary: {summary:?}"
        );
        assert!(store.apply_raw_toml(multi_site_doc).is_ok());
        assert_eq!(store.load().server.target, "http://127.0.0.1:3001");
        assert_eq!(store.load().sites.len(), 2);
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
alerts = { enabled = true, email = { enabled = true, smtp_host = \"smtp.qq.com\", username = \"alerts@example.com\", password = \"sg_inline_smtp_password_2027\", to = [\"ops@example.com\"] } }
";
        fs::write(&cfg_path, inline_doc)?;
        let store = ConfigStore::from_file(cfg_path)?;

        // L1: Export redacts inline `admin.auth_token`, `security.bypass_token`, and nested `alerts.email.password`:
        let exported = store.export_redacted_toml()?;
        assert!(!exported.contains("sg_inline_admin_secret_token_2026"));
        assert!(!exported.contains("sg_inline_bypass_secret_token_2026"));
        assert!(!exported.contains("sg_inline_smtp_password_2027"));
        assert!(exported.contains(REDACTED_TOML_SECRET));

        // Round-trip raw TOML apply restores nested inline `alerts.email.password`:
        let round_tripped = store.apply_raw_toml(&exported)?;
        assert_eq!(
            round_tripped.alerts.email.password.as_deref(),
            Some("sg_inline_smtp_password_2027")
        );

        // M2: Visual `apply_admin_patch` preserves sibling settings inside inline tables (including inline `[alerts.email]`):
        let mut email_patch = crate::config::EmailAlertPolicyPatch::default();
        email_patch.from_name = Some(String::from("SilkGate Ops"));
        let mut alerts_patch = crate::config::AlertsPolicyPatch::default();
        alerts_patch.email = Some(email_patch);
        store.apply_admin_patch(&AdminConfigPatch {
            protection_mode: Some(ProtectionMode::Observe),
            alerts: Some(alerts_patch),
            ..AdminConfigPatch::default()
        })?;
        let reloaded = store.load();
        assert_eq!(reloaded.security.protection_mode, ProtectionMode::Observe);
        assert_eq!(reloaded.security.cookie_ttl_secs, 7200);
        assert_eq!(reloaded.server.trusted_proxies, vec!["10.0.0.0/8".parse()?]);
        assert!(reloaded.alerts.email.enabled);
        assert_eq!(
            reloaded.alerts.email.smtp_host.as_deref(),
            Some("smtp.qq.com")
        );
        assert_eq!(
            reloaded.alerts.email.password.as_deref(),
            Some("sg_inline_smtp_password_2027")
        );
        assert_eq!(
            reloaded.alerts.email.from_name.as_deref(),
            Some("SilkGate Ops")
        );
        assert_eq!(
            reloaded.admin.auth_token.as_deref(),
            Some("sg_inline_admin_secret_token_2026")
        );
        assert_eq!(
            reloaded.security.bypass_token.as_deref(),
            Some("sg_inline_bypass_secret_token_2026")
        );

        // Startup-only `server.bind` mutation fails with restart-required error:
        let bind_err = store
            .validate_raw_toml(
                "[server]\nbind = \"0.0.0.0:9090\"\ntarget = \"http://127.0.0.1:3000\"\n",
            )
            .err()
            .map(|err| err.to_string())
            .unwrap_or_default();
        assert!(
            bind_err.contains("`server.bind` is a startup listener"),
            "expected startup listener error for server.bind, got: {bind_err}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
