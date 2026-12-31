//! Multi-domain `Rustls` SNI certificate resolver (`ResolvesServerCert`) and hot-reloadable server TLS builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use aws_lc_rs::digest::{SHA256, digest};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::acme_manager::AcmeManager;
use super::listener::ListenerError;
use crate::config::{ConfigError, SilkGateConfig};
use crate::core::acme_domain::parse_x509_validity_and_dns_sans;
use crate::core::alerts::CertHealthObservation;
use crate::core::route_policy::{
    canonicalize_host_pattern, host_pattern_matches, host_pattern_matches_rfc6125_single_label,
    normalize_request_host,
};

#[derive(Debug)]
struct SniSiteEntry {
    host_pattern: String,
    certified_key: Arc<CertifiedKey>,
}

/// Thread-safe `Rustls` SNI certificate selector supporting exact virtual-host domains,
/// RFC 6125 single-label wildcard certificates (`*.example.com`), and an optional default fallback certificate.
#[derive(Debug)]
pub struct SniCertResolver {
    exact_sites: Vec<SniSiteEntry>,
    wildcard_sites: Vec<SniSiteEntry>,
    fallback_cert: Option<Arc<CertifiedKey>>,
    covered_dns_sans: Vec<String>,
    manual_cert_expiries: Vec<(String, u64)>,
}

impl SniCertResolver {
    fn resolve_server_name(&self, raw_server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw_sni) = raw_server_name
            && let Some(normalized) = normalize_request_host(raw_sni)
        {
            for entry in &self.exact_sites {
                if host_pattern_matches(&entry.host_pattern, &normalized) {
                    return Some(Arc::clone(&entry.certified_key));
                }
            }
            for entry in &self.wildcard_sites {
                if host_pattern_matches_rfc6125_single_label(&entry.host_pattern, &normalized) {
                    return Some(Arc::clone(&entry.certified_key));
                }
            }
        }
        self.fallback_cert.as_ref().map(Arc::clone)
    }

    /// Computes the SHA-256 leaf-certificate fingerprint that this resolver selects for `raw_host`.
    #[must_use]
    pub fn resolve_cert_sha256_for_host(&self, raw_host: Option<&str>) -> Option<[u8; 32]> {
        let certified = self.resolve_server_name(raw_host)?;
        leaf_cert_sha256(&certified)
    }

    /// Checks whether any active leaf certificate's `subjectAltName` covers `canonical_host`.
    #[must_use]
    pub fn covers_host(&self, canonical_host: &str) -> bool {
        let needle = canonical_host.trim().trim_end_matches('.');
        for san in &self.covered_dns_sans {
            if san.eq_ignore_ascii_case(needle) {
                return true;
            }
            if let Some(suffix) = san.strip_prefix("*.")
                && host_pattern_matches_rfc6125_single_label(san, needle)
                && !suffix.is_empty()
            {
                return true;
            }
        }
        false
    }
}

/// Computes the SHA-256 digest of a [`CertifiedKey`]'s leaf X.509 DER certificate.
#[must_use]
pub fn leaf_cert_sha256(certified_key: &CertifiedKey) -> Option<[u8; 32]> {
    let leaf_der = certified_key.end_entity_cert().ok()?;
    digest(&SHA256, leaf_der.as_ref())
        .as_ref()
        .first_chunk::<32>()
        .copied()
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_server_name(client_hello.server_name())
    }
}

/// Parses and validates a PEM certificate chain and matching private key into an [`Arc<CertifiedKey>`].
///
/// # Errors
///
/// Returns [`ListenerError`] if either PEM file cannot be read/parsed or the private key does not
/// match the leaf X.509 certificate's public key.
pub fn load_certified_key_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, ListenerError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let _ = provider.clone().install_default();

    let certs_iter = CertificateDer::pem_file_iter(cert_path)
        .map_err(|err| ListenerError::Pem(format!("`{}`: {err}", cert_path.display())))?;
    let mut certs = Vec::new();
    for item in certs_iter {
        let cert =
            item.map_err(|err| ListenerError::Pem(format!("`{}`: {err}", cert_path.display())))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ListenerError::Pem(format!(
            "no PEM certificates found in `{}`",
            cert_path.display()
        )));
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|err| ListenerError::Pem(format!("`{}`: {err}", key_path.display())))?;
    let signing_key = provider.key_provider.load_private_key(key)?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified.keys_match()?;
    Ok(Arc::new(certified))
}

/// Paired `Rustls` server configuration and SNI certificate resolver ready for atomic publication.
#[derive(Debug, Clone)]
pub struct ActiveGatewayTls {
    /// Compiled `Rustls` server configuration (`h2` + `http/1.1` ALPN).
    pub server_config: Arc<RustlsServerConfig>,
    /// Underlying SNI certificate resolver used to inspect leaf-certificate identities.
    pub resolver: Arc<SniCertResolver>,
}

/// Builds a multi-certificate SNI-aware [`RustlsServerConfig`] (`X25519MLKEM768` + `h2` / `http/1.1` ALPN)
/// from `[tls]` and `[[sites]]`, returning `Ok(None)` when neither configures TLS certificates.
///
/// # Errors
///
/// Returns [`ListenerError`] if any configured PEM certificate or private key fails to load or match.
pub fn load_gateway_rustls_server_config(
    config: &SilkGateConfig,
) -> Result<Option<Arc<RustlsServerConfig>>, ListenerError> {
    Ok(load_gateway_rustls_bundle(config)?.map(|bundle| bundle.server_config))
}

/// Builds both the [`RustlsServerConfig`] and its [`SniCertResolver`] from `[tls]` and `[[sites]]`.
///
/// # Errors
///
/// Returns [`ListenerError`] if any configured PEM certificate or private key fails to load or match.
pub fn load_gateway_rustls_bundle(
    config: &SilkGateConfig,
) -> Result<Option<ActiveGatewayTls>, ListenerError> {
    load_gateway_rustls_bundle_with_acme(config, None)
}

/// Builds both the [`RustlsServerConfig`] and its [`SniCertResolver`] from manual `[tls]` / `[[sites]]`
/// PEM files merged with any persisted/issued certificates from `acme`.
///
/// Manual `cert_file` / `key_file` entries always take precedence over ACME-managed certificates.
///
/// # Errors
///
/// Returns [`ListenerError`] if any configured manual PEM certificate or private key fails to load or match.
pub fn load_gateway_rustls_bundle_with_acme(
    config: &SilkGateConfig,
    acme: Option<&AcmeManager>,
) -> Result<Option<ActiveGatewayTls>, ListenerError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if !config.has_tls_configured() {
        return Ok(None);
    }

    let mut covered_dns_sans = Vec::new();
    let mut manual_cert_expiries: Vec<(String, u64)> = Vec::new();
    let record_cert_sans = |ck: &CertifiedKey,
                            label_hint: Option<&str>,
                            out: &mut Vec<String>,
                            expiries: &mut Vec<(String, u64)>| {
        if let Ok(leaf) = ck.end_entity_cert()
            && let Some(meta) = parse_x509_validity_and_dns_sans(leaf.as_ref())
        {
            let label = label_hint
                .filter(|s| !s.is_empty())
                .or_else(|| meta.dns_sans.first().map(String::as_str))
                .unwrap_or("default-tls")
                .to_owned();
            if !expiries.iter().any(|(d, _)| d == &label) {
                expiries.push((label, meta.not_after_unix));
            }
            for san in meta.dns_sans {
                if !out.contains(&san) {
                    out.push(san);
                }
            }
        }
    };

    let mut key_cache: HashMap<(PathBuf, PathBuf), Arc<CertifiedKey>> = HashMap::new();
    let mut load_cached = |cert: &Path, key: &Path| -> Result<Arc<CertifiedKey>, ListenerError> {
        let cache_key = (cert.to_path_buf(), key.to_path_buf());
        if let Some(existing) = key_cache.get(&cache_key) {
            return Ok(Arc::clone(existing));
        }
        let loaded = load_certified_key_from_pem(cert, key)?;
        key_cache.insert(cache_key, Arc::clone(&loaded));
        Ok(loaded)
    };

    let explicit_default = match config.tls.files() {
        Some((cert, key)) => {
            let ck = load_cached(cert, key)?;
            record_cert_sans(&ck, None, &mut covered_dns_sans, &mut manual_cert_expiries);
            Some(ck)
        }
        None => None,
    };

    let mut exact_sites = Vec::new();
    let mut wildcard_sites = Vec::new();
    let mut first_site_cert: Option<Arc<CertifiedKey>> = None;

    for site in &config.sites {
        let Some((cert, key)) = site.tls_files() else {
            continue;
        };
        let certified_key = load_cached(cert, key)?;
        let host_pattern =
            canonicalize_host_pattern(&site.host).unwrap_or_else(|_| site.host.trim().to_owned());
        record_cert_sans(
            &certified_key,
            Some(&host_pattern),
            &mut covered_dns_sans,
            &mut manual_cert_expiries,
        );
        if first_site_cert.is_none() {
            first_site_cert = Some(Arc::clone(&certified_key));
        }
        let entry = SniSiteEntry {
            host_pattern,
            certified_key,
        };
        if entry.host_pattern.starts_with("*.") {
            wildcard_sites.push(entry);
        } else {
            exact_sites.push(entry);
        }
    }

    let mut first_acme_cert: Option<Arc<CertifiedKey>> = None;
    if config.tls.acme_enabled
        && let Some(acme_mgr) = acme
    {
        acme_mgr.load_persisted_certs_for_config(config);
        let managed_order = config.collect_managed_acme_domains();
        let active_acme = acme_mgr.active_certificates();
        for domain in &managed_order {
            if let Some((_, ck, meta)) = active_acme.iter().find(|(d, _, _)| d == domain) {
                for san in &meta.dns_sans {
                    if !covered_dns_sans.contains(san) {
                        covered_dns_sans.push(san.clone());
                    }
                }
                if first_acme_cert.is_none() {
                    first_acme_cert = Some(Arc::clone(ck));
                }
                let already_manual = exact_sites
                    .iter()
                    .any(|entry| entry.host_pattern.eq_ignore_ascii_case(domain));
                if !already_manual {
                    exact_sites.push(SniSiteEntry {
                        host_pattern: domain.clone(),
                        certified_key: Arc::clone(ck),
                    });
                }
            }
        }
    }

    // Most specific wildcard (`*.api.example.com`) wins over broader (`*.example.com`).
    wildcard_sites.sort_by_key(|entry| std::cmp::Reverse(entry.host_pattern.len()));

    let fallback_cert = explicit_default.or(first_site_cert).or(first_acme_cert);
    if fallback_cert.is_none() && !config.tls.acme_enabled {
        return Ok(None);
    }

    let resolver = Arc::new(SniCertResolver {
        exact_sites,
        wildcard_sites,
        fallback_cert,
        covered_dns_sans,
        manual_cert_expiries,
    });
    let dyn_resolver: Arc<dyn ResolvesServerCert> = Arc::<SniCertResolver>::clone(&resolver);
    let mut server_config = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(dyn_resolver);
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(ActiveGatewayTls {
        server_config: Arc::new(server_config),
        resolver,
    }))
}

/// Live listener TLS reload handle shared with [`crate::proxy::handlers::ProxyRuntime`] and
/// [`crate::admin::api::AdminState`] so Web Admin or `SIGHUP` updates to `[tls]` or `[[sites]]`
/// hot-swap SNI certificates (including `0ms` HTTP <-> HTTPS transitions) without restarting.
#[derive(Debug, Clone, Default)]
pub enum ListenerTlsReloadHandle {
    /// Standalone store or test context without an attached daemon listener.
    #[default]
    Unbound,
    /// Bound TCP listener supporting wait-free `0ms` HTTP <-> HTTPS transitions and SNI certificate swaps.
    Bound {
        /// Shared optional `Rustls` configuration read by `accept()` on each new TCP connection.
        listener_tls: Arc<ArcSwapOption<RustlsServerConfig>>,
        /// Shared optional [`SniCertResolver`] used to compare handshake vs target certificate identities.
        active_resolver: Arc<ArcSwapOption<SniCertResolver>>,
    },
}

impl ListenerTlsReloadHandle {
    /// Creates a bound reload handle initialized with an optional startup [`ActiveGatewayTls`] bundle.
    #[must_use]
    pub fn bound(initial: Option<ActiveGatewayTls>) -> Self {
        let (srv, res) = match initial {
            Some(bundle) => (Some(bundle.server_config), Some(bundle.resolver)),
            None => (None, None),
        };
        Self::Bound {
            listener_tls: Arc::new(ArcSwapOption::from(srv)),
            active_resolver: Arc::new(ArcSwapOption::from(res)),
        }
    }

    /// Borrows the shared [`ArcSwapOption<RustlsServerConfig>`] passed into the TCP accept loop.
    #[must_use]
    pub fn listener_swap(&self) -> Option<Arc<ArcSwapOption<RustlsServerConfig>>> {
        match self {
            Self::Unbound => None,
            Self::Bound { listener_tls, .. } => Some(Arc::clone(listener_tls)),
        }
    }

    /// Returns `true` when the bound TCP listener currently terminates HTTPS.
    #[must_use]
    pub fn is_https_active(&self) -> bool {
        match self {
            Self::Unbound => false,
            Self::Bound { listener_tls, .. } => listener_tls.load().is_some(),
        }
    }

    /// Resolves the SHA-256 leaf-certificate fingerprint currently authoritative for `raw_host`.
    #[must_use]
    pub fn active_cert_sha256_for_host(&self, raw_host: Option<&str>) -> Option<[u8; 32]> {
        match self {
            Self::Unbound => None,
            Self::Bound {
                active_resolver, ..
            } => active_resolver
                .load_full()
                .and_then(|resolver| resolver.resolve_cert_sha256_for_host(raw_host)),
        }
    }

    /// Checks whether any currently loaded TLS certificate covers `canonical_host`.
    #[must_use]
    pub fn active_cert_covers_host(&self, canonical_host: &str) -> bool {
        match self {
            Self::Unbound => false,
            Self::Bound {
                active_resolver, ..
            } => active_resolver
                .load_full()
                .is_some_and(|resolver| resolver.covers_host(canonical_host)),
        }
    }

    /// Exports remaining-validity observations for active manual PEM certificates (`[alerts]`).
    #[must_use]
    pub fn manual_cert_health_observations(&self) -> Vec<CertHealthObservation> {
        let Self::Bound {
            active_resolver, ..
        } = self
        else {
            return Vec::new();
        };
        let Some(resolver) = active_resolver.load_full() else {
            return Vec::new();
        };
        resolver
            .manual_cert_expiries
            .iter()
            .map(|(domain, not_after)| CertHealthObservation {
                domain: domain.clone(),
                expires_at_unix: Some(*not_after),
                consecutive_failures: 0,
                last_error: None,
            })
            .collect()
    }

    /// Validates and builds replacement TLS configuration for `candidate` before committing a config update.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any configured PEM certificate chain or private key fails to parse or match.
    pub fn prepare_update(
        &self,
        candidate: &SilkGateConfig,
    ) -> Result<Option<ActiveGatewayTls>, ConfigError> {
        self.prepare_update_with_acme(candidate, None)
    }

    /// Validates and builds replacement TLS configuration merging manual PEM certs with `acme`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any configured manual PEM certificate chain or private key fails to parse or match.
    pub fn prepare_update_with_acme(
        &self,
        candidate: &SilkGateConfig,
        acme: Option<&AcmeManager>,
    ) -> Result<Option<ActiveGatewayTls>, ConfigError> {
        match self {
            Self::Unbound => Ok(None),
            Self::Bound { .. } => {
                load_gateway_rustls_bundle_with_acme(candidate, acme).map_err(|err| {
                    ConfigError::Validation(format!("TLS certificate reload failed: {err}"))
                })
            }
        }
    }

    /// Atomically publishes a pre-validated [`ActiveGatewayTls`] bundle (or `None` for plain HTTP) onto the listener.
    pub fn commit_update(&self, prepared: Option<ActiveGatewayTls>) {
        if let Self::Bound {
            listener_tls,
            active_resolver,
        } = self
        {
            if let Some(bundle) = prepared {
                listener_tls.store(Some(bundle.server_config));
                active_resolver.store(Some(bundle.resolver));
            } else {
                listener_tls.store(None);
                active_resolver.store(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::SiteConfig;

    const CERT_A_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIByzCCAXGgAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a28wCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBExDzANBgNVBAMMBnNpdGVfYTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABKx1dCkG1BU/AzAuGR5t0+b+7qEIf0RKZaFk
AhH7KL4/vcgRFR96Y06W0pvz7bt/o/ooyhg95nCZP5gvx4tNYTGjgZAwgY0wCQYD
VR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHgYDVR0R
BBcwFYITc2l0ZS1hLmV4YW1wbGUudGVzdDAdBgNVHQ4EFgQUSaWrBIBFrG0Nsm/K
+ynOAHLZQBMwHwYDVR0jBBgwFoAUmP04IeQrDaLR7nj9jyzAWOhTiL4wCgYIKoZI
zj0EAwIDSAAwRQIhAPh1m4N/K8RYXRRhdp2n0lmAacASbKA9PqtB5/jygCMZAiBz
0sBFF77yFhrYzFXD1qcohACOKyqBqxZZ9a2w0gto2Q==
-----END CERTIFICATE-----
";

    const KEY_A_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNY2JPyEIRDSBbSee
EZ+WwpHE0rbazDh0U0FHkUfqDxShRANCAASsdXQpBtQVPwMwLhkebdPm/u6hCH9E
SmWhZAIR+yi+P73IERUfemNOltKb8+27f6P6KMoYPeZwmT+YL8eLTWEx
-----END PRIVATE KEY-----
";

    const CERT_WILD_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBzDCCAXOgAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a3EwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBMxETAPBgNVBAMMCHdpbGRjYXJkMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE07vXV22TuIAH6WORrOd9XuPpJkzS+BtV
M+QevPePYZBu6Mz7uw1OYxXuCuLLQfBHLFdKddoPJdQhK3r1U2Zw56OBkDCBjTAJ
BgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAeBgNV
HREEFzAVghMqLndpbGQuZXhhbXBsZS50ZXN0MB0GA1UdDgQWBBRvlh5Se48eIRTg
QNwjJxjt8Xj4uzAfBgNVHSMEGDAWgBSY/Tgh5CsNotHueP2PLMBY6FOIvjAKBggq
hkjOPQQDAgNHADBEAiAiTzabzWbFYaVpHyWlITTlPYN56oBfoIuGSJNLv2IuewIg
cOJ9wp9SscLdW+Ne9bM/mrPBQwLUaqmYE5kgvPbfYmg=
-----END CERTIFICATE-----
";

    const KEY_WILD_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVHdfEcEiHp37+zBJ
NN49BPuTZJ/XYs9m/4cx9EstfsehRANCAATTu9dXbZO4gAfpY5Gs531e4+kmTNL4
G1Uz5B68949hkG7ozPu7DU5jFe4K4stB8EcsV0p12g8l1CErevVTZnDn
-----END PRIVATE KEY-----
";

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "sg-sni-unit-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn pem_loader_rejects_mismatched_private_key_empty_cert_and_missing_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_dir("errors");
        fs::create_dir_all(&dir)?;
        let cert_a = dir.join("a.crt");
        let key_wild = dir.join("wild.key");
        let empty = dir.join("empty.crt");
        fs::write(&cert_a, CERT_A_PEM)?;
        fs::write(&key_wild, KEY_WILD_PEM)?;
        fs::write(&empty, "# comment only\n")?;

        // Mismatched certificate and private key MUST fail `keys_match()`:
        assert!(load_certified_key_from_pem(&cert_a, &key_wild).is_err());
        // Empty PEM certificate file MUST fail cleanly:
        assert!(load_certified_key_from_pem(&empty, &key_wild).is_err());
        // Non-existent path MUST fail cleanly:
        assert!(load_certified_key_from_pem(&dir.join("missing.crt"), &key_wild).is_err());

        // Plain HTTP config with zero TLS returns `Ok(None)`:
        assert!(load_gateway_rustls_server_config(&SilkGateConfig::default_local())?.is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sni_resolver_selects_exact_over_single_label_wildcard_and_falls_back_on_multi_label()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_dir("resolver");
        fs::create_dir_all(&dir)?;
        let cert_a = dir.join("a.crt");
        let key_a = dir.join("a.key");
        let cert_w = dir.join("wild.crt");
        let key_w = dir.join("wild.key");
        fs::write(&cert_a, CERT_A_PEM)?;
        fs::write(&key_a, KEY_A_PEM)?;
        fs::write(&cert_w, CERT_WILD_PEM)?;
        fs::write(&key_w, KEY_WILD_PEM)?;

        let ck_a = load_certified_key_from_pem(&cert_a, &key_a)?;
        let ck_w = load_certified_key_from_pem(&cert_w, &key_w)?;
        let resolver = SniCertResolver {
            exact_sites: vec![SniSiteEntry {
                host_pattern: String::from("special.wild.example.test"),
                certified_key: Arc::clone(&ck_a),
            }],
            wildcard_sites: vec![SniSiteEntry {
                host_pattern: String::from("*.wild.example.test"),
                certified_key: Arc::clone(&ck_w),
            }],
            fallback_cert: Some(Arc::clone(&ck_a)),
            covered_dns_sans: Vec::new(),
            manual_cert_expiries: Vec::new(),
        };

        // Exact match wins over wildcard:
        assert!(
            resolver
                .resolve_server_name(Some("SPECIAL.wild.example.test."))
                .is_some_and(|resolved| Arc::ptr_eq(&resolved, &ck_a))
        );
        // Single-label subdomain matches wildcard:
        assert!(
            resolver
                .resolve_server_name(Some("app.wild.example.test"))
                .is_some_and(|resolved| Arc::ptr_eq(&resolved, &ck_w))
        );
        // Two-label subdomain `a.b.wild.example.test` does NOT match RFC 6125 wildcard -> falls back:
        assert!(
            resolver
                .resolve_server_name(Some("a.b.wild.example.test"))
                .is_some_and(|resolved| Arc::ptr_eq(&resolved, &ck_a))
        );
        // Missing SNI falls back:
        assert!(
            resolver
                .resolve_server_name(None)
                .is_some_and(|resolved| Arc::ptr_eq(&resolved, &ck_a))
        );

        // Sites-only TLS config without `[tls]` uses the first configured site cert as fallback:
        let mut cfg = SilkGateConfig::default_local();
        let mut s1 = SiteConfig::new("site-a.example.test", "http://127.0.0.1:3001");
        s1.cert_file = Some(cert_a.clone());
        s1.key_file = Some(key_a.clone());
        let mut s2 = SiteConfig::new("alias-a.example.test", "http://127.0.0.1:3002");
        s2.cert_file = Some(cert_a);
        s2.key_file = Some(key_a);
        cfg.sites = vec![s1, s2];
        let built = load_gateway_rustls_server_config(&cfg)?;
        assert!(built.is_some());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
