//! Multi-domain `Rustls` SNI certificate resolver (`ResolvesServerCert`) and hot-reloadable server TLS builder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::listener::ListenerError;
use crate::config::SilkGateConfig;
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

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw_sni) = client_hello.server_name()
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
        Some(Arc::clone(&self.fallback_cert))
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
