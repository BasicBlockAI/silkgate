//! Multi-domain `Rustls` SNI certificate resolver (`ResolvesServerCert`) and hot-reloadable server TLS builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::listener::ListenerError;
use crate::config::{ConfigError, SilkGateConfig};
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
/// RFC 6125 single-label wildcard certificates (`*.example.com`), and a default fallback certificate.
#[derive(Debug)]
pub struct SniCertResolver {
    exact_sites: Vec<SniSiteEntry>,
    wildcard_sites: Vec<SniSiteEntry>,
    fallback_cert: Arc<CertifiedKey>,
}

impl SniCertResolver {
    fn resolve_server_name(&self, raw_server_name: Option<&str>) -> Arc<CertifiedKey> {
        if let Some(raw_sni) = raw_server_name
            && let Some(normalized) = normalize_request_host(raw_sni)
        {
            for entry in &self.exact_sites {
                if host_pattern_matches(&entry.host_pattern, &normalized) {
                    return Arc::clone(&entry.certified_key);
                }
            }
            for entry in &self.wildcard_sites {
                if host_pattern_matches_rfc6125_single_label(&entry.host_pattern, &normalized) {
                    return Arc::clone(&entry.certified_key);
                }
            }
        }
        Arc::clone(&self.fallback_cert)
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.resolve_server_name(client_hello.server_name()))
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

/// Builds a multi-certificate SNI-aware [`RustlsServerConfig`] (`X25519MLKEM768` + `h2` / `http/1.1` ALPN)
/// from `[tls]` and `[[sites]]`, returning `Ok(None)` when neither configures TLS certificates.
///
/// # Errors
///
/// Returns [`ListenerError`] if any configured PEM certificate or private key fails to load or match.
pub fn load_gateway_rustls_server_config(
    config: &SilkGateConfig,
) -> Result<Option<Arc<RustlsServerConfig>>, ListenerError> {
    if !config.has_tls_configured() {
        return Ok(None);
    }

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
        Some((cert, key)) => Some(load_cached(cert, key)?),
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
        if first_site_cert.is_none() {
            first_site_cert = Some(Arc::clone(&certified_key));
        }
        let host_pattern =
            canonicalize_host_pattern(&site.host).unwrap_or_else(|_| site.host.trim().to_owned());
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

    // Most specific wildcard (`*.api.example.com`) wins over broader (`*.example.com`).
    wildcard_sites.sort_by_key(|entry| std::cmp::Reverse(entry.host_pattern.len()));

    let Some(fallback_cert) = explicit_default.or(first_site_cert) else {
        return Ok(None);
    };

    let resolver = Arc::new(SniCertResolver {
        exact_sites,
        wildcard_sites,
        fallback_cert,
    });
    let mut server_config = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(Arc::new(server_config)))
}

/// Live listener TLS reload handle shared with [`crate::proxy::handlers::ProxyRuntime`] and
/// [`crate::admin::api::AdminState`] so Web Admin updates to `[tls]` or `[[sites]]` certificates
/// hot-swap active SNI certificates in `0ms`.
#[derive(Debug, Clone, Default)]
pub enum ListenerTlsReloadHandle {
    /// Standalone store or test context without an attached daemon listener.
    #[default]
    Unbound,
    /// Bound plain-HTTP TCP listener (activating TLS requires restarting `silkgate`).
    PlainHttp,
    /// Bound HTTPS TCP listener whose [`RustlsServerConfig`] can be swapped atomically.
    Https(Arc<ArcSwap<RustlsServerConfig>>),
}

impl ListenerTlsReloadHandle {
    /// Validates and builds replacement TLS configuration for `candidate` before committing a config update.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if switching between plain HTTP and HTTPS on a bound listener or if
    /// any configured PEM certificate chain or private key fails to parse or match.
    pub fn prepare_update(
        &self,
        candidate: &SilkGateConfig,
    ) -> Result<Option<Arc<RustlsServerConfig>>, ConfigError> {
        match self {
            Self::Unbound => Ok(None),
            Self::PlainHttp => {
                if candidate.has_tls_configured() {
                    Err(ConfigError::Validation(String::from(
                        "enabling TLS certificates on an active HTTP listener requires restarting SilkGate",
                    )))
                } else {
                    Ok(None)
                }
            }
            Self::Https(_) => match load_gateway_rustls_server_config(candidate) {
                Ok(Some(fresh_tls)) => Ok(Some(fresh_tls)),
                Ok(None) => Err(ConfigError::Validation(String::from(
                    "cannot disable TLS on an active HTTPS listener without restarting SilkGate",
                ))),
                Err(err) => Err(ConfigError::Validation(format!(
                    "TLS certificate reload failed: {err}"
                ))),
            },
        }
    }

    /// Atomically publishes a pre-validated [`RustlsServerConfig`] onto an active HTTPS listener.
    pub fn commit_update(&self, prepared: Option<Arc<RustlsServerConfig>>) {
        if let (Self::Https(holder), Some(fresh_tls)) = (self, prepared) {
            holder.store(fresh_tls);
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
            fallback_cert: Arc::clone(&ck_a),
        };

        // Exact match wins over wildcard:
        assert!(Arc::ptr_eq(
            &resolver.resolve_server_name(Some("SPECIAL.wild.example.test.")),
            &ck_a
        ));
        // Single-label subdomain matches wildcard:
        assert!(Arc::ptr_eq(
            &resolver.resolve_server_name(Some("app.wild.example.test")),
            &ck_w
        ));
        // Two-label subdomain `a.b.wild.example.test` does NOT match RFC 6125 wildcard -> falls back:
        assert!(Arc::ptr_eq(
            &resolver.resolve_server_name(Some("a.b.wild.example.test")),
            &ck_a
        ));
        // Missing SNI falls back:
        assert!(Arc::ptr_eq(&resolver.resolve_server_name(None), &ck_a));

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
