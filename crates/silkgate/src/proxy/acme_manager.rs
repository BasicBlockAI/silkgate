//! Lock-free runtime ACME certificate manager, background 30-day renewal worker, challenge tables,
//! and live Web Admin status projections.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

use super::acme_cert::load_certified_key_from_pem_bytes;
use super::acme_client::{ActiveChallengeMap, IssueCertParams, issue_domain_certificate};
use super::sni_tls::{ListenerTlsReloadHandle, load_gateway_rustls_bundle_with_acme};
use crate::config::{ConfigStore, SilkGateConfig};
use crate::core::acme_domain::{
    ParsedLeafCertMeta, canonicalize_acme_domain, compute_acme_backoff_secs,
    is_valid_acme_challenge_token, should_renew_acme_cert,
};
use crate::core::alerts::CertHealthObservation;
use crate::core::route_policy::normalize_request_host;

/// Lifecycle state of an individual ACME-managed domain exposed to the Web Admin UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeDomainState {
    /// Queued for initial certificate issuance check.
    Pending,
    /// Currently negotiating an RFC 8555 ACME challenge with the CA.
    Issuing,
    /// Valid certificate is active in `SniCertResolver` and persisted on disk.
    Valid,
    /// Previous attempt failed; exponential backoff timer is active (can be bypassed via Retry Now).
    RetryScheduled,
}

/// Per-domain ACME certificate status row projected in `GET /api/config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeDomainStatusView {
    /// Canonical lowercase DNS domain name.
    pub domain: String,
    /// Current issuance / renewal lifecycle state.
    pub state: AcmeDomainState,
    /// Leaf X.509 `notAfter` Unix timestamp (`0` when no certificate has been issued yet).
    pub expires_at_unix: u64,
    /// Next scheduled retry Unix timestamp when `state == RetryScheduled` (`0` otherwise).
    pub next_retry_unix: u64,
    /// Human-readable error message from the last failed attempt, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Gateway-wide automatic ACME HTTPS summary projected in `GET /api/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeStatusView {
    /// Whether `tls.acme_enabled` is active.
    pub enabled: bool,
    /// Effective ACME v2 directory URL.
    pub directory_url: String,
    /// Whether the plain-HTTP `:80` `HTTP-01` & `http -> https` redirect listener is currently bound.
    pub http_redirect_active: bool,
    /// Bound HTTP redirect socket address string, if active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_redirect_addr: Option<String>,
    /// Live status for every managed exact public domain.
    pub domains: Vec<AcmeDomainStatusView>,
    /// Wildcard `[[sites]]` hosts (`*.example.com`) skipped because HTTP-01 / TLS-ALPN-01 cannot issue wildcards.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_wildcards: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ManagedCertEntry {
    pub(crate) certified_key: Arc<CertifiedKey>,
    pub(crate) meta: ParsedLeafCertMeta,
}

#[derive(Debug, Clone, Default)]
struct DomainFailureRecord {
    consecutive_failures: u32,
    next_retry_unix: u64,
    last_error: String,
}

/// Wait-free data-plane ACME challenge & certificate store paired with an async background reconciler.
pub struct AcmeManager {
    managed_certs: ArcSwap<HashMap<String, ManagedCertEntry>>,
    active_directory_url: ArcSwap<Option<String>>,
    http01_tokens: DashMap<String, String>,
    alpn01_configs: DashMap<String, Arc<RustlsServerConfig>>,
    issuing_domain: ArcSwap<Option<String>>,
    failures: Mutex<HashMap<String, DomainFailureRecord>>,
    http_redirect_active: AtomicBool,
    http_redirect_addr: ArcSwap<Option<String>>,
    wake_notify: Notify,
}

impl std::fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManager")
            .field(
                "http_redirect_active",
                &self.http_redirect_active.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for AcmeManager {
    fn default() -> Self {
        Self::empty()
    }
}

impl AcmeManager {
    /// Creates an empty in-memory manager (`0` disk I/O).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            managed_certs: ArcSwap::from_pointee(HashMap::new()),
            active_directory_url: ArcSwap::from_pointee(None),
            http01_tokens: DashMap::new(),
            alpn01_configs: DashMap::new(),
            issuing_domain: ArcSwap::from_pointee(None),
            failures: Mutex::new(HashMap::new()),
            http_redirect_active: AtomicBool::new(false),
            http_redirect_addr: ArcSwap::from_pointee(None),
            wake_notify: Notify::new(),
        }
    }

    /// Initializes from `config`, synchronously loading any valid persisted `<acme_storage_dir>/certs/`
    /// PEM pairs in `< 2 ms` so gateway restarts serve HTTPS immediately without contacting the CA.
    #[must_use]
    pub fn from_config(config: &SilkGateConfig) -> Self {
        let manager = Self::empty();
        if config.tls.acme_enabled {
            manager.load_persisted_certs_for_config(config);
        }
        manager
    }

    /// Synchronizes cached certificates against `config`, invalidating stale account/certificate files
    /// when `tls.acme_directory_url` changes (e.g. switching Let's Encrypt Staging to Production).
    pub fn load_persisted_certs_for_config(&self, config: &SilkGateConfig) {
        let desired_dir_url = config.effective_acme_directory_url().trim();
        let storage_dir = config.acme_storage_dir();
        let ca_marker_path = storage_dir.join("ca_directory.txt");
        let disk_dir_url = fs::read_to_string(&ca_marker_path)
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mem_mismatch = self
            .active_directory_url
            .load()
            .as_deref()
            .is_some_and(|prev| prev != desired_dir_url);
        let disk_mismatch = disk_dir_url
            .as_deref()
            .is_some_and(|prev| prev != desired_dir_url);

        if mem_mismatch || disk_mismatch {
            self.managed_certs.store(Arc::new(HashMap::new()));
            if let Ok(mut fail_guard) = self.failures.lock() {
                fail_guard.clear();
            }
            if disk_mismatch {
                let _ = fs::remove_file(storage_dir.join("account.key"));
                let _ = fs::remove_file(&ca_marker_path);
                let _ = fs::remove_dir_all(storage_dir.join("certs"));
            }
        }
        self.active_directory_url
            .store(Arc::new(Some(desired_dir_url.to_owned())));
        self.load_persisted_certs_from_dir(&storage_dir);
    }

    /// Loads any persisted `<storage_dir>/certs/<domain>.{bundle.pem,crt,key}` bundles that have not yet expired.
    pub fn load_persisted_certs_from_dir(&self, storage_dir: &Path) {
        let certs_dir = storage_dir.join("certs");
        let Ok(entries) = fs::read_dir(&certs_dir) else {
            return;
        };
        let mut candidate_domains = BTreeSet::new();
        for entry in entries.flatten() {
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let maybe_stem = file_name
                .strip_suffix(".bundle.pem")
                .or_else(|| file_name.strip_suffix(".crt"));
            if let Some(raw_domain) = maybe_stem
                && let Ok(domain) = canonicalize_acme_domain(raw_domain)
            {
                candidate_domains.insert(domain);
            }
        }

        let now_unix = current_unix_secs();
        let mut loaded = (**self.managed_certs.load()).clone();
        for domain in candidate_domains {
            let bundle_path = certs_dir.join(format!("{domain}.bundle.pem"));
            let bundle_loaded = fs::read(&bundle_path).ok().and_then(|raw_bundle| {
                let zeroized = Zeroizing::new(raw_bundle);
                load_certified_key_from_pem_bytes(&zeroized, &zeroized).ok()
            });
            let resolved = bundle_loaded.or_else(|| {
                let crt_path = certs_dir.join(format!("{domain}.crt"));
                let key_path = certs_dir.join(format!("{domain}.key"));
                let cert_pem = fs::read(crt_path).ok()?;
                let key_pem = Zeroizing::new(fs::read(key_path).ok()?);
                load_certified_key_from_pem_bytes(&cert_pem, &key_pem).ok()
            });

            if let Some((certified_key, meta)) = resolved
                && meta.not_after_unix > now_unix
                && meta.covers_domain(&domain)
            {
                loaded.insert(
                    domain,
                    ManagedCertEntry {
                        certified_key,
                        meta,
                    },
                );
            }
        }
        if !loaded.is_empty() {
            self.managed_certs.store(Arc::new(loaded));
        }
    }

    /// Snapshot of currently valid ACME-managed `(domain, CertifiedKey, ParsedLeafCertMeta)` entries.
    #[must_use]
    pub(crate) fn active_certificates(
        &self,
    ) -> Vec<(String, Arc<CertifiedKey>, ParsedLeafCertMeta)> {
        let now_unix = current_unix_secs();
        self.managed_certs
            .load()
            .iter()
            .filter(|(_, item)| item.meta.not_after_unix > now_unix)
            .map(|(dom, item)| {
                (
                    dom.clone(),
                    Arc::clone(&item.certified_key),
                    item.meta.clone(),
                )
            })
            .collect()
    }

    /// Looks up an active RFC 8555 `HTTP-01` `keyAuthorization` response for `/.well-known/acme-challenge/<token>`.
    #[must_use]
    pub fn lookup_http01_token(&self, token: &str) -> Option<String> {
        if !is_valid_acme_challenge_token(token) {
            return None;
        }
        self.http01_tokens
            .get(token)
            .map(|entry| entry.value().clone())
    }

    /// Looks up an active RFC 8737 `TLS-ALPN-01` (`acme-tls/1`) `RustlsServerConfig` for `raw_sni`.
    #[must_use]
    pub fn lookup_alpn01_config(&self, raw_sni: Option<&str>) -> Option<Arc<RustlsServerConfig>> {
        let normalized = normalize_request_host(raw_sni?)?;
        self.alpn01_configs
            .get(normalized.as_ref())
            .map(|entry| Arc::clone(entry.value()))
    }

    /// Updates whether the `:80` `HTTP-01` & HTTP-to-HTTPS redirect listener is currently bound.
    pub(crate) fn set_http_redirect_status(&self, bound_addr: Option<String>) {
        self.http_redirect_active
            .store(bound_addr.is_some(), Ordering::Release);
        self.http_redirect_addr.store(Arc::new(bound_addr));
    }

    /// Wakes the background ACME worker after a configuration reload or domain addition.
    pub fn notify_config_changed(&self, config: &SilkGateConfig) {
        if config.tls.acme_enabled {
            self.load_persisted_certs_for_config(config);
        }
        self.wake_notify.notify_one();
    }

    /// Clears all domain failure backoff timers and immediately wakes the ACME reconciler (`POST /api/tls/acme/retry`).
    pub fn trigger_immediate_retry(&self) {
        if let Ok(mut guard) = self.failures.lock() {
            guard.clear();
        }
        self.wake_notify.notify_one();
    }

    /// Snapshots ACME certificate expiry and consecutive renewal failure observations for `[alerts]`.
    #[must_use]
    pub fn cert_health_observations(&self, config: &SilkGateConfig) -> Vec<CertHealthObservation> {
        if !config.tls.acme_enabled {
            return Vec::new();
        }
        let managed_domains = config.collect_managed_acme_domains();
        let certs = self.managed_certs.load();
        let failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut out = Vec::with_capacity(managed_domains.len());
        for domain in managed_domains {
            let expires_at_unix = certs.get(&domain).map(|c| c.meta.not_after_unix);
            let (consecutive_failures, last_error) = match failures.get(&domain) {
                Some(fail) => (
                    fail.consecutive_failures,
                    (!fail.last_error.is_empty()).then(|| fail.last_error.clone()),
                ),
                None => (0, None),
            };
            out.push(CertHealthObservation {
                domain,
                expires_at_unix,
                consecutive_failures,
                last_error,
            });
        }
        out
    }

    /// Projects live ACME certificate & domain status for `GET /api/config`.
    #[must_use]
    pub fn status_view(&self, config: &SilkGateConfig) -> AcmeStatusView {
        let managed_domains = config.collect_managed_acme_domains();
        let certs = self.managed_certs.load();
        let issuing = self.issuing_domain.load();
        let failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let now_unix = current_unix_secs();

        let mut domains = Vec::with_capacity(managed_domains.len());
        for domain in managed_domains {
            let currently_issuing = issuing.as_deref() == Some(domain.as_str());
            let valid_cert = certs
                .get(&domain)
                .filter(|item| item.meta.not_after_unix > now_unix);
            let failure = failures.get(&domain);

            let (state, expires_at_unix, next_retry_unix, last_error) = if currently_issuing {
                (
                    AcmeDomainState::Issuing,
                    valid_cert.map_or(0, |c| c.meta.not_after_unix),
                    0,
                    failure.map(|f| f.last_error.clone()),
                )
            } else if let Some(cert) = valid_cert {
                (
                    AcmeDomainState::Valid,
                    cert.meta.not_after_unix,
                    failure.map_or(0, |f| f.next_retry_unix),
                    failure.map(|f| f.last_error.clone()),
                )
            } else if let Some(fail) = failure {
                (
                    AcmeDomainState::RetryScheduled,
                    0,
                    fail.next_retry_unix,
                    Some(fail.last_error.clone()),
                )
            } else {
                (AcmeDomainState::Pending, 0, 0, None)
            };

            domains.push(AcmeDomainStatusView {
                domain,
                state,
                expires_at_unix,
                next_retry_unix,
                last_error,
            });
        }

        AcmeStatusView {
            enabled: config.tls.acme_enabled,
            directory_url: config.effective_acme_directory_url().to_owned(),
            http_redirect_active: self.http_redirect_active.load(Ordering::Acquire),
            http_redirect_addr: (*self.http_redirect_addr.load_full()).clone(),
            domains,
            skipped_wildcards: config.skipped_wildcard_acme_hosts(),
        }
    }

    async fn reconcile_once(&self, store: &ConfigStore, tls_listener: &ListenerTlsReloadHandle) {
        let config = store.load();
        if !config.tls.acme_enabled {
            return;
        }
        self.load_persisted_certs_for_config(&config);
        let storage_dir = config.acme_storage_dir();
        let directory_url = config.effective_acme_directory_url().to_owned();
        let contact_email = config.tls.acme_email.clone();
        let domains = config.collect_managed_acme_domains();
        let prefer_http01 = self.http_redirect_active.load(Ordering::Acquire);
        drop(config);

        for domain in domains {
            let now_unix = current_unix_secs();
            let already_fresh = self.managed_certs.load().get(&domain).is_some_and(|item| {
                !should_renew_acme_cert(
                    item.meta.not_before_unix,
                    item.meta.not_after_unix,
                    now_unix,
                )
            });
            if already_fresh {
                continue;
            }
            let in_backoff = self
                .failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&domain)
                .is_some_and(|rec| now_unix < rec.next_retry_unix);
            if in_backoff {
                continue;
            }

            self.issuing_domain.store(Arc::new(Some(domain.clone())));
            let outcome = issue_domain_certificate(IssueCertParams {
                directory_url: &directory_url,
                contact_email: contact_email.as_deref(),
                storage_dir: &storage_dir,
                domain: &domain,
                challenges: ActiveChallengeMap {
                    http01_tokens: &self.http01_tokens,
                    alpn01_configs: &self.alpn01_configs,
                    prefer_http01,
                },
            })
            .await;
            self.issuing_domain.store(Arc::new(None));

            match outcome {
                Ok(bundle) => {
                    let mut next_map = (**self.managed_certs.load()).clone();
                    next_map.insert(
                        domain.clone(),
                        ManagedCertEntry {
                            certified_key: bundle.certified_key,
                            meta: bundle.meta,
                        },
                    );
                    self.managed_certs.store(Arc::new(next_map));
                    if let Ok(mut fail_guard) = self.failures.lock() {
                        fail_guard.remove(&domain);
                    }
                    store.with_current_locked(|latest_cfg| {
                        if let Ok(prepared) =
                            load_gateway_rustls_bundle_with_acme(latest_cfg, Some(self))
                        {
                            tls_listener.commit_update(prepared);
                        }
                    });
                }
                Err(err_msg) => {
                    eprintln!("ACME certificate issuance for `{domain}` deferred: {err_msg}");
                    let finished_unix = current_unix_secs();
                    let mut fail_guard = self
                        .failures
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let next_count = fail_guard
                        .get(&domain)
                        .map_or(1, |prev| prev.consecutive_failures.saturating_add(1));
                    let delay = compute_acme_backoff_secs(next_count);
                    fail_guard.insert(
                        domain,
                        DomainFailureRecord {
                            consecutive_failures: next_count,
                            next_retry_unix: finished_unix.saturating_add(delay),
                            last_error: err_msg,
                        },
                    );
                }
            }
        }
    }
}

/// Spawns the non-blocking background ACME issuance and 30-day renewal worker loop.
pub fn spawn_acme_reconcile_loop(
    store: Arc<ConfigStore>,
    acme: Arc<AcmeManager>,
    tls_listener: ListenerTlsReloadHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Brief initial yield so primary listeners finish binding before any local HTTP-01 / TLS-ALPN-01 probe arrives.
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = acme.reconcile_once(&store, &tls_listener) => {
                    acme.issuing_domain.store(Arc::new(None));
                }
            }
            acme.issuing_domain.store(Arc::new(None));
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = acme.wake_notify.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
