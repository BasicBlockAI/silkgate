//! PKCS#10 CSR P-256 public-key extractor and RFC 8737 (`TLS-ALPN-01`) / RFC 8555 (`HTTP-01`)
//! challenge verification probes used by the in-process mock ACME CA.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rcgen::{PKCS_ECDSA_P256_SHA256, PublicKeyData, SignatureAlgorithm};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct AlpnCaptureVerifier {
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for AlpnCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured_leaf.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

pub(super) struct CsrPublicKey {
    raw_bit_string_payload: Vec<u8>,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.raw_bit_string_payload
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) = input.split_first()?;
    let (&len_head, after_len_head) = after_tag.split_first()?;
    let (content_len, content_and_rest) = if (len_head & 0x80) == 0 {
        (usize::from(len_head), after_len_head)
    } else {
        let num_bytes = usize::from(len_head & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let (len_bytes, rest) = after_len_head.split_at_checked(num_bytes)?;
        let mut acc = 0_usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, rest)
    };
    let (value, remaining) = content_and_rest.split_at_checked(content_len)?;
    Some((tag, value, remaining))
}

pub(super) fn extract_p256_pubkey_from_pkcs10_csr(csr_der: &[u8]) -> Option<CsrPublicKey> {
    let (0x30, csr_body, _) = read_der_tlv(csr_der)? else {
        return None;
    };
    let (0x30, req_info, _) = read_der_tlv(csr_body)? else {
        return None;
    };
    let (_, _, after_ver) = read_der_tlv(req_info)?;
    let (_, _, after_subj) = read_der_tlv(after_ver)?;
    let (0x30, spki_body, _) = read_der_tlv(after_subj)? else {
        return None;
    };
    let (0x30, _alg_id, after_alg) = read_der_tlv(spki_body)? else {
        return None;
    };
    let (0x03, bit_string, _) = read_der_tlv(after_alg)? else {
        return None;
    };
    let (&0x00, pubkey_bytes) = bit_string.split_first()? else {
        return None;
    };
    Some(CsrPublicKey {
        raw_bit_string_payload: pubkey_bytes.to_vec(),
    })
}

pub(super) async fn verify_tls_alpn_01_probe(
    https_addr: SocketAddr,
    domain: &str,
    expected_key_auth: &str,
) -> Result<(), String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let captured_leaf = Arc::new(Mutex::new(None));
    let mut client_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AlpnCaptureVerifier {
            captured_leaf: Arc::clone(&captured_leaf),
        }))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(https_addr)
        .await
        .map_err(|e| format!("TLS-ALPN-01 connect error: {e}"))?;
    let sni = ServerName::try_from(domain.to_owned()).map_err(|e| e.to_string())?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS-ALPN-01 handshake error: {e}"))?;
    let (_, conn) = tls_stream.get_ref();
    if conn.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return Err(String::from("gateway did not negotiate `acme-tls/1` ALPN"));
    }
    let leaf_der = captured_leaf
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or_else(|| String::from("missing peer leaf certificate in TLS-ALPN-01"))?;

    let digest = Sha256::digest(expected_key_auth.as_bytes());
    let mut needle = Vec::with_capacity(48);
    needle.extend_from_slice(&[
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F, // OID 1.3.6.1.5.5.7.1.31
        0x01, 0x01, 0xFF, // critical BOOLEAN TRUE
        0x04, 0x22, 0x04, 0x20, // extnValue OCTET STRING wrapping 32-byte OCTET STRING
    ]);
    needle.extend_from_slice(&digest);
    if !leaf_der
        .windows(needle.len())
        .any(|win| win == needle.as_slice())
    {
        return Err(String::from(
            "TLS-ALPN-01 leaf certificate missing critical `id-pe-acmeIdentifier` SHA-256 extension",
        ));
    }
    Ok(())
}

pub(super) async fn verify_http_01_probe(
    http_addr: SocketAddr,
    domain: &str,
    token: &str,
    expected_key_auth: &str,
) -> Result<(), String> {
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "http://{http_addr}/.well-known/acme-challenge/{token}"
        ))
        .header(header::HOST, domain)
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = client.request(req).await.map_err(|e| e.to_string())?;
    if resp.status() != StatusCode::OK {
        return Err(format!("HTTP-01 probe returned HTTP {}", resp.status()));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    if body.as_ref() != expected_key_auth.as_bytes() {
        return Err(String::from(
            "HTTP-01 body did not match expected keyAuthorization",
        ));
    }
    Ok(())
}
