//! Pure-Rust X.509 CSR generator, RFC 8737 `TLS-ALPN-01` (`acme-tls/1`) ephemeral responder builder,
//! and in-memory PEM certificate + private-key loader.

use std::sync::Arc;

use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::core::acme_domain::{ParsedLeafCertMeta, parse_x509_validity_and_dns_sans};

/// RFC 8737 §3 `id-pe-acmeIdentifier` OID (`1.3.6.1.5.5.7.1.31`).
const OID_PE_ACME_IDENTIFIER: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

/// RFC 8737 §4 ALPN protocol identifier (`"acme-tls/1"`).
pub(crate) const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// Generates a fresh `ECDSA P-256` private key (PKCS#8 PEM wrapped in [`Zeroizing`]) and a DER-encoded
/// PKCS#10 Certificate Signing Request (`CSR`) for `canonical_domain`.
pub(crate) fn generate_domain_csr_and_private_key(
    canonical_domain: &str,
) -> Result<(Vec<u8>, Zeroizing<String>), String> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("failed generating P-256 domain key: {err}"))?;
    let mut params = CertificateParams::new(vec![canonical_domain.to_owned()])
        .map_err(|err| format!("invalid domain `{canonical_domain}` for CSR: {err}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, canonical_domain);
    params.distinguished_name = dn;

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|err| format!("failed serializing X.509 CSR for `{canonical_domain}`: {err}"))?;
    let private_key_pem = Zeroizing::new(key_pair.serialize_pem());
    Ok((csr.der().to_vec(), private_key_pem))
}

#[derive(Debug)]
struct AlpnChallengeCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for AlpnChallengeCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Builds an ephemeral self-signed `RustlsServerConfig` negotiating exclusively `acme-tls/1` ALPN
/// and carrying the critical RFC 8737 `id-pe-acmeIdentifier` (`SHA-256(key_authorization)`) extension.
pub(crate) fn build_tls_alpn_01_server_config(
    canonical_domain: &str,
    key_authorization: &str,
) -> Result<Arc<RustlsServerConfig>, String> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let _ = provider.clone().install_default();

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("failed generating ephemeral ALPN-01 key: {err}"))?;
    let mut params = CertificateParams::new(vec![canonical_domain.to_owned()])
        .map_err(|err| format!("invalid domain `{canonical_domain}` for ALPN-01: {err}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, canonical_domain);
    params.distinguished_name = dn;

    // RFC 8737 §3: `extnValue` is an ASN.1 DER `OCTET STRING` (`0x04, 0x20`) wrapping 32-byte SHA-256.
    let auth_sha256 = Sha256::digest(key_authorization.as_bytes());
    let mut der_octet_string = Vec::with_capacity(34);
    der_octet_string.extend_from_slice(&[0x04, 0x20]);
    der_octet_string.extend_from_slice(&auth_sha256);

    let mut acme_ext = CustomExtension::from_oid_content(OID_PE_ACME_IDENTIFIER, der_octet_string);
    acme_ext.set_criticality(true);
    params.custom_extensions.push(acme_ext);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| format!("failed signing ephemeral ALPN-01 certificate: {err}"))?;
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let private_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| format!("failed parsing ephemeral ALPN-01 key: {err}"))?;
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(|err| format!("failed loading ephemeral ALPN-01 signing key: {err}"))?;

    // Note: `with_single_cert` invokes `webpki::EndEntityCert`, which rejects RFC 8737's mandatory
    // critical `id-pe-acmeIdentifier` extension as an unknown critical extension. Resolving the
    // freshly self-signed `CertifiedKey` directly via `ResolvesServerCert` preserves RFC 8737 §3.
    let certified_key = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key));
    let mut server_config = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlpnChallengeCertResolver(certified_key)));
    server_config.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
    Ok(Arc::new(server_config))
}

/// Parses and validates a PEM certificate chain + private key slice into a `Rustls` [`CertifiedKey`]
/// together with its leaf X.509 validity timestamps and DNS `subjectAltName` entries.
pub(crate) fn load_certified_key_from_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<CertifiedKey>, ParsedLeafCertMeta), String> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let _ = provider.clone().install_default();

    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_pem) {
        let cert = item.map_err(|err| format!("invalid PEM certificate: {err}"))?;
        certs.push(cert);
    }
    let Some(leaf_der) = certs.first() else {
        return Err(String::from(
            "certificate chain contains zero PEM certificates",
        ));
    };
    let meta = parse_x509_validity_and_dns_sans(leaf_der.as_ref()).ok_or_else(|| {
        String::from("failed parsing X.509 validity or SAN metadata from leaf certificate")
    })?;

    let private_key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| format!("invalid PEM private key: {err}"))?;
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .map_err(|err| format!("unsupported private key algorithm: {err}"))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|err| format!("certificate and private key do not match: {err}"))?;

    Ok((Arc::new(certified), meta))
}
