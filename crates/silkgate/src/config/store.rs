//! Lock-free `ArcSwap<SilkGateConfig>` runtime store with atomic disk persistence.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use super::alerts::AlertsPolicyPatch;
use super::atomic_fs::{AtomicFileMode, write_atomic_with_mode};
use super::challenge::ChallengePageConfig;
use super::gearbox::GearboxConfig;
use super::geoip::GeoIpPolicyPatch;
use super::logging::LoggingPolicyPatch;
use super::schema::{
    BotsConfig, ConfigError, IpRuleMode, ProtectionMode, RouteGateLevel, RouteRule, SilkGateConfig,
    parse_flexible_ip_net,
};
use super::server::TlsPolicyPatch;
use super::sites::SiteConfig;
use super::toml_patch::apply_patch_to_document;
pub(super) use super::toml_patch::set_table_item;

/// Control-plane mutation payload submitted by the embedded Web Admin UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfigPatch {
    /// Updated default upstream origin target (`[server].target`).
    #[serde(default)]
    pub upstream_target: Option<String>,
    /// Updated global protection mode (`"enforce" | "observe"`).
    #[serde(default)]
    pub protection_mode: Option<ProtectionMode>,
    /// Updated opt-in upstream `X-Silkgate-*` identity/GeoIP headers toggle.
    #[serde(default)]
    pub expose_identity_headers: Option<bool>,
    /// Updated trusted reverse-proxy / CDN origin-pull CIDRs (`[server].trusted_proxies`).
    #[serde(default)]
    pub trusted_proxies: Option<Vec<String>>,
    /// Updated 1-click official Cloudflare edge CIDR trust toggle (`[server].trust_cloudflare_ips`).
    #[serde(default)]
    pub trust_cloudflare_ips: Option<bool>,
    /// Updated authoritative outer-edge CDN client-IP header (`Some("")` clears back to `None`).
    #[serde(default)]
    pub real_ip_header: Option<String>,
    /// Updated cookie lifetime in seconds.
    #[serde(default)]
    pub cookie_ttl_secs: Option<u32>,
    /// Updated cross-subdomain cookie domain (`Some("")` clears back to host-only `None`).
    #[serde(default)]
    pub cookie_domain: Option<String>,
    /// Updated automatic HTML `<head>` `sdk.js` injection flag.
    #[serde(default)]
    pub auto_inject_sdk: Option<bool>,
    /// Updated cross-origin `X-Silkgate-Sig` allowed signing domain list.
    #[serde(default)]
    pub api_sig_domains: Option<Vec<String>>,
    /// Updated strict IP subnet binding flag.
    #[serde(default)]
    pub strict_ip_binding: Option<bool>,
    /// Updated catch-all static media subresource exemption flag.
    #[serde(default)]
    pub exempt_static_assets: Option<bool>,
    /// Updated verify rate limit per minute.
    #[serde(default)]
    pub verify_rate_limit_per_min: Option<u32>,
    /// Updated `X-Silkgate-Bypass` secret token (`Some("")` clears and disables the bypass token).
    #[serde(default)]
    pub bypass_token: Option<String>,
    /// Updated custom allowlisted IPs / CIDRs.
    #[serde(default)]
    pub allow_ips: Option<Vec<String>>,
    /// Updated custom blocklisted IPs / CIDRs.
    #[serde(default)]
    pub deny_ips: Option<Vec<String>>,
    /// Updated optional visitor challenge support email and legal (`Impressum`) footer links.
    #[serde(default)]
    pub challenge: Option<ChallengePageConfig>,
    /// Updated 5-category crawler policy configuration.
    #[serde(default)]
    pub bots: Option<BotsConfig>,
    /// Updated cloud-datacenter ASN escalation and custom ASN overrides.
    #[serde(default)]
    pub geoip: Option<GeoIpPolicyPatch>,
    /// Updated experimental Origin-Aware Auto-Gearbox configuration.
    #[serde(default)]
    pub gearbox: Option<GearboxConfig>,
    /// Updated non-blocking `JSONL` security event stream mode (`"off" | "file" | "stdout"`).
    #[serde(default)]
    pub logging: Option<LoggingPolicyPatch>,
    /// Updated cold-path anomaly webhook alert policy (`[alerts]`).
    #[serde(default)]
    pub alerts: Option<AlertsPolicyPatch>,
    /// Updated standalone `[tls]` / automatic ACME HTTPS settings.
    #[serde(default)]
    pub tls: Option<TlsPolicyPatch>,
    /// Updated multi-domain virtual-host routing & SNI TLS table (`[[sites]]`).
    #[serde(default)]
    pub sites: Option<Vec<SiteConfig>>,
    /// Updated ordered `[[routes]]` table list.
    #[serde(default)]
    pub routes: Option<Vec<RouteRule>>,
}

/// Thread-safe configuration holder giving `0 ms` wait-free reads on the request hot path.
#[derive(Debug)]
pub struct ConfigStore {
    pub(super) active: ArcSwap<SilkGateConfig>,
    pub(super) revision: AtomicU64,
    pub(super) backing_path: Option<PathBuf>,
    pub(super) honor_env_overrides: bool,
    pub(super) write_gate: Mutex<()>,
}

impl ConfigStore {
    /// Initializes a live store backed by a `silkgate.toml` file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file cannot be read, parsed, or validated.
    pub fn from_file(path: PathBuf) -> Result<Self, ConfigError> {
        let initial = SilkGateConfig::from_file(&path)?;
        Ok(Self {
            active: ArcSwap::from_pointee(initial),
            revision: AtomicU64::new(1),
            backing_path: Some(path),
            honor_env_overrides: false,
            write_gate: Mutex::new(()),
        })
    }

    /// Initializes a live store backed by `silkgate.toml` while honoring `SILKGATE_BIND`,
    /// `SILKGATE_TARGET`, `SILKGATE_ADMIN_TOKEN`, `SILKGATE_METRICS_TOKEN`,
    /// `SILKGATE_BYPASS_TOKEN`, `SILKGATE_MASTER_SECRET`, and `SILKGATE_EVENT_LOG` across both
    /// startup and disk reloads.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the file or environment overrides fail validation.
    pub fn from_file_with_env(path: PathBuf) -> Result<Self, ConfigError> {
        let initial = SilkGateConfig::from_file_with_env(&path)?;
        Ok(Self {
            active: ArcSwap::from_pointee(initial),
            revision: AtomicU64::new(1),
            backing_path: Some(path),
            honor_env_overrides: true,
            write_gate: Mutex::new(()),
        })
    }

    /// Initializes an in-memory store (used for tests or zero-config CLI runs).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `initial` fails semantic validation.
    pub fn in_memory(mut initial: SilkGateConfig) -> Result<Self, ConfigError> {
        initial.validate()?;
        initial.rebuild_compiled_indexes();
        Ok(Self {
            active: ArcSwap::from_pointee(initial),
            revision: AtomicU64::new(1),
            backing_path: None,
            honor_env_overrides: false,
            write_gate: Mutex::new(()),
        })
    }

    /// Wait-free hot-path snapshot read (`0` mutexes or rwlocks).
    #[must_use]
    pub fn load(&self) -> Guard<Arc<SilkGateConfig>> {
        self.active.load()
    }

    /// Monotonically increasing configuration generation counter bumped on every committed reload or patch.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(super) fn publish_validated(&self, validated: Arc<SilkGateConfig>) {
        self.active.store(validated);
        self.revision.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns the backing `silkgate.toml` filesystem path, if any.
    #[must_use]
    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    /// Runs `operation` against the active [`SilkGateConfig`] under the store write lock so side-effect
    /// commits (such as background ACME certificate publication) stay strictly serialized with Admin
    /// patches and `SIGHUP` disk reloads.
    pub fn with_current_locked<R>(&self, operation: impl FnOnce(&SilkGateConfig) -> R) -> R {
        let _guard = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.active.load();
        operation(&current)
    }

    /// Re-reads and validates `silkgate.toml` from disk, swapping atomically on success.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves the active snapshot untouched if the new file is invalid.
    pub fn reload_from_disk(&self) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.reload_from_disk_with(|_| Ok(())).map(|(cfg, ())| cfg)
    }

    /// Re-reads and validates `silkgate.toml` from disk, running `preflight` (such as parsing replacement
    /// TLS certificate chains) under the store write lock BEFORE publishing the new configuration snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves the active snapshot untouched if disk parsing, schema
    /// validation, or `preflight` fails.
    pub fn reload_from_disk_with<T>(
        &self,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
    ) -> Result<(Arc<SilkGateConfig>, T), ConfigError> {
        let mut out_slot: Option<T> = None;
        let (fresh, _deferred) =
            self.reload_from_disk_preserving_startup_and_commit(preflight, |_, prepared| {
                out_slot = Some(prepared);
            })?;
        let Some(prepared) = out_slot else {
            return Err(ConfigError::Validation(String::from(
                "missing preflight output after disk reload",
            )));
        };
        Ok((fresh, prepared))
    }

    /// Re-reads and validates `silkgate.toml` from disk for an active daemon, preserving already-bound
    /// startup socket/bootstrap fields (returning any deferred startup field names) while atomically
    /// publishing all hot-reloadable changes (`[[sites]]`, `[[routes]]`, `[tls]`, `[bots]`, etc.)
    /// together with `commit` under the store write lock.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves active state untouched if disk parsing, schema validation,
    /// or `preflight` fails.
    pub fn reload_from_disk_preserving_startup_and_commit<T>(
        &self,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
        commit: impl FnOnce(&Arc<SilkGateConfig>, T),
    ) -> Result<(Arc<SilkGateConfig>, Vec<&'static str>), ConfigError> {
        let _guard = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(path) = &self.backing_path else {
            let current = self.active.load_full();
            let prepared = preflight(&current)?;
            commit(&current, prepared);
            return Ok((current, Vec::new()));
        };
        let current = self.active.load_full();
        let mut loaded = if self.honor_env_overrides {
            SilkGateConfig::from_file_with_env(path)?
        } else {
            SilkGateConfig::from_file(path)?
        };
        let deferred = super::raw_toml::preserve_bound_startup_fields(&current, &mut loaded);
        let prepared = preflight(&loaded)?;
        let fresh = Arc::new(loaded);
        self.publish_validated(Arc::clone(&fresh));
        commit(&fresh, prepared);
        Ok((fresh, deferred))
    }

    /// Applies a Web Admin configuration patch, preserving manual TOML comments on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if validation or atomic disk persistence fails.
    pub fn apply_admin_patch(
        &self,
        patch: &AdminConfigPatch,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.apply_admin_patch_with(patch, |_| Ok(()))
            .map(|(cfg, ())| cfg)
    }

    /// Applies a Web Admin configuration patch after running `preflight` (such as parsing replacement
    /// TLS certificate chains) under the store write lock before persisting or swapping active state.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves both active state and disk untouched if validation,
    /// `preflight`, or atomic persistence fails.
    pub fn apply_admin_patch_with<T>(
        &self,
        patch: &AdminConfigPatch,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
    ) -> Result<(Arc<SilkGateConfig>, T), ConfigError> {
        let mut out_slot: Option<T> = None;
        let updated = self.apply_admin_patch_and_commit(patch, preflight, |_, prepared| {
            out_slot = Some(prepared);
        })?;
        let Some(prepared) = out_slot else {
            return Err(ConfigError::Validation(String::from(
                "missing preflight output after admin patch commit",
            )));
        };
        Ok((updated, prepared))
    }

    /// Applies a Web Admin configuration patch and runs `commit` atomically alongside configuration
    /// publication under the single store write lock.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] and leaves both active state and disk untouched if validation,
    /// `preflight`, or atomic persistence fails.
    pub fn apply_admin_patch_and_commit<T>(
        &self,
        patch: &AdminConfigPatch,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
        commit: impl FnOnce(&Arc<SilkGateConfig>, T),
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.try_apply_patch_locked_and_commit(|_| Ok(Some(patch.clone())), preflight, commit)
    }

    pub(super) fn apply_patch_locked(
        &self,
        build_patch: impl FnOnce(&SilkGateConfig) -> Option<AdminConfigPatch>,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.try_apply_patch_locked(|current| Ok(build_patch(current)))
    }

    pub(super) fn try_apply_patch_locked(
        &self,
        build_patch: impl FnOnce(&SilkGateConfig) -> Result<Option<AdminConfigPatch>, ConfigError>,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.try_apply_patch_locked_and_commit(build_patch, |_| Ok(()), |_, ()| {})
    }

    fn try_apply_patch_locked_and_commit<T>(
        &self,
        build_patch: impl FnOnce(&SilkGateConfig) -> Result<Option<AdminConfigPatch>, ConfigError>,
        preflight: impl FnOnce(&SilkGateConfig) -> Result<T, ConfigError>,
        commit: impl FnOnce(&Arc<SilkGateConfig>, T),
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let _guard = self
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let current = self.active.load_full();
        let Some(patch) = build_patch(&current)? else {
            let prepared = preflight(&current)?;
            commit(&current, prepared);
            return Ok(current);
        };
        let base_toml = self.read_current_toml_text()?;
        let mut document: DocumentMut = base_toml.parse()?;
        apply_patch_to_document(&mut document, &patch);

        let rendered = document.to_string();
        let mut parsed: SilkGateConfig = toml::from_str(&rendered)?;
        if self.honor_env_overrides {
            parsed.apply_env_overrides();
        }
        let _ = super::raw_toml::preserve_bound_startup_fields(&current, &mut parsed);
        parsed.validate()?;
        parsed.rebuild_compiled_indexes();
        let prepared = preflight(&parsed)?;
        let contains_secrets = parsed.contains_inline_secrets();
        let validated = Arc::new(parsed);
        self.persist_toml_if_backed(&rendered, contains_secrets)?;
        self.publish_validated(Arc::clone(&validated));
        commit(&validated, prepared);
        Ok(validated)
    }

    /// Prepends an `"exempt"` route rule for 1-click false-positive allowlisting from the Admin UI.
    ///
    /// If an identical `"exempt"` rule already exists lower down in `[[routes]]` (potentially
    /// shadowed by a broader `/api/*` rule), it is moved to index `0` and deduplicated under
    /// the store write lock.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path_pattern` is invalid or disk persistence fails.
    pub fn prepend_exempt_route(
        &self,
        path_pattern: &str,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.prepend_exempt_route_for_host(None, path_pattern)
    }

    /// Prepends an `"exempt"` route rule optionally scoped to `raw_host` (`None` matches all domains).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `raw_host` or `path_pattern` is invalid or disk persistence fails.
    pub fn prepend_exempt_route_for_host(
        &self,
        raw_host: Option<&str>,
        path_pattern: &str,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.prepend_exempt_route_for_host_and_commit(raw_host, path_pattern, |_| {})
    }

    /// Prepends an `"exempt"` route rule optionally scoped to `raw_host` and runs `on_commit`
    /// atomically under the store write lock alongside configuration publication.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `raw_host` or `path_pattern` is invalid or disk persistence fails.
    pub fn prepend_exempt_route_for_host_and_commit(
        &self,
        raw_host: Option<&str>,
        path_pattern: &str,
        on_commit: impl FnOnce(&Arc<SilkGateConfig>),
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let canonical_host = match raw_host.map(str::trim).filter(|h| !h.is_empty()) {
            Some(non_empty) => Some(
                crate::core::route_policy::canonicalize_host_pattern(non_empty).map_err(
                    |reason| {
                        ConfigError::Validation(format!(
                            "allowlist host `{non_empty}` is invalid: {reason}"
                        ))
                    },
                )?,
            ),
            None => None,
        };
        let trimmed = path_pattern.trim();
        if !trimmed.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "allowlist path `{trimmed}` must start with `/`"
            )));
        }
        if trimmed.contains('*') {
            return Err(ConfigError::Validation(
                "quick allowlist requires an exact path without `*` wildcards; edit `[[routes]]` explicitly for subtree exemptions"
                    .to_owned(),
            ));
        }
        let canonical = crate::core::bots::canonicalize_policy_path(trimmed);
        if trimmed == "/" || canonical == "/" || canonical.contains('*') {
            return Err(ConfigError::Validation(
                "quick allowlist cannot exempt the site root `/` or wildcard patterns; edit `[[routes]]` explicitly if intentional"
                    .to_owned(),
            ));
        }

        let target_pattern = trimmed.to_owned();
        self.try_apply_patch_locked_and_commit(
            move |current| {
                if canonical_host.is_none() && current.has_multi_domain_policy() {
                    return Err(ConfigError::Validation(
                        "quick allowlist requires an explicit `host` when multi-domain `[[sites]]` or host-scoped `[[routes]]` are configured; edit `[[routes]]` explicitly to exempt all domains"
                            .to_owned(),
                    ));
                }
                let matches_existing_host =
                    |rule_host: Option<&str>| match (&canonical_host, rule_host) {
                        (None, None) => true,
                        (Some(target_h), Some(existing_h)) => {
                            crate::core::route_policy::canonicalize_host_pattern(existing_h)
                                .is_ok_and(|canon| canon == *target_h)
                        }
                        _ => false,
                    };
                let is_target_exempt = |rule: &RouteRule| {
                    matches_existing_host(rule.host.as_deref())
                        && rule.pattern == target_pattern
                        && rule.level == RouteGateLevel::Exempt
                };
                let already_pinned_first = current.routes.first().is_some_and(is_target_exempt)
                    && !current.routes.iter().skip(1).any(is_target_exempt);
                if already_pinned_first {
                    return Ok(None);
                }

                let mut updated_routes = Vec::with_capacity(current.routes.len() + 1);
                let mut new_rule = RouteRule::new(target_pattern.clone(), RouteGateLevel::Exempt);
                new_rule.host.clone_from(&canonical_host);
                updated_routes.push(new_rule);
                updated_routes.extend(
                    current
                        .routes
                        .iter()
                        .filter(|rule| !is_target_exempt(rule))
                        .cloned(),
                );
                Ok(Some(AdminConfigPatch {
                    routes: Some(updated_routes),
                    ..AdminConfigPatch::default()
                }))
            },
            |_| Ok(()),
            |committed, ()| on_commit(committed),
        )
    }

    /// Applies a 1-click IP / CIDR access rule (`allow`, `deny`, or `clear`) and hot-reloads `silkgate.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `raw_ip_or_cidr` is malformed, violates loopback/broad-prefix guards,
    /// or fails atomic disk persistence.
    pub fn upsert_ip_rule(
        &self,
        raw_ip_or_cidr: &str,
        mode: IpRuleMode,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let target_net = parse_flexible_ip_net(raw_ip_or_cidr)?;
        self.apply_patch_locked(move |current| {
            let mut allow_list: Vec<IpNet> = current
                .security
                .allow_ips
                .iter()
                .copied()
                .filter(|&item| item != target_net)
                .collect();
            let mut deny_list: Vec<IpNet> = current
                .security
                .deny_ips
                .iter()
                .copied()
                .filter(|&item| item != target_net)
                .collect();

            match mode {
                IpRuleMode::Clear => {}
                IpRuleMode::Allow => allow_list.push(target_net),
                IpRuleMode::Deny => deny_list.push(target_net),
            }

            Some(AdminConfigPatch {
                allow_ips: Some(
                    allow_list
                        .into_iter()
                        .map(|network| network.to_string())
                        .collect(),
                ),
                deny_ips: Some(
                    deny_list
                        .into_iter()
                        .map(|network| network.to_string())
                        .collect(),
                ),
                ..AdminConfigPatch::default()
            })
        })
    }

    pub(super) fn read_current_toml_text(&self) -> Result<String, ConfigError> {
        if let Some(path) = &self.backing_path
            && path.exists()
        {
            return fs::read_to_string(path).map_err(|source| ConfigError::Io {
                path: path.clone(),
                source,
            });
        }
        let current = self.active.load_full();
        toml::to_string_pretty(&*current).map_err(|err| {
            ConfigError::Validation(format!("failed to serialize active config: {err}"))
        })
    }

    pub(super) fn persist_toml_if_backed(
        &self,
        rendered: &str,
        contains_secrets: bool,
    ) -> Result<(), ConfigError> {
        let Some(path) = &self.backing_path else {
            return Ok(());
        };
        write_atomic_with_mode(
            path,
            rendered.as_bytes(),
            AtomicFileMode::ConfigFile { contains_secrets },
        )
        .map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })
    }
}
