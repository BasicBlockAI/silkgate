//! RFC 8555 (`ACME v2`) & RFC 7515/7638 `ES256` (`ECDSA P-256`) account key persistence,
//! JWK SHA-256 thumbprint calculation, and Flattened JWS request signing.

use std::fs;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::config::atomic_fs::{AtomicFileMode, write_atomic_with_mode};

/// Persistent `ECDSA P-256` (`ES256`) ACME account identity with precomputed RFC 7638 JWK thumbprint.
pub(crate) struct AcmeAccountKey {
    key_pair: EcdsaKeyPair,
    coord_x_encoded: String,
    coord_y_encoded: String,
    jwk_thumbprint: String,
}

impl std::fmt::Debug for AcmeAccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeAccountKey")
            .field("jwk_thumbprint", &self.jwk_thumbprint)
            .finish_non_exhaustive()
    }
}

impl AcmeAccountKey {
    /// Loads an existing `0600` PKCS#8 PEM account key from `path`, or generates and persists a new one.
    pub(crate) fn load_or_create(path: &Path) -> Result<Self, String> {
        let rng = SystemRandom::new();
        if path.is_file() {
            let raw_pem = Zeroizing::new(fs::read(path).map_err(|err| {
                format!(
                    "failed reading ACME account key `{}`: {err}",
                    path.display()
                )
            })?);
            let parsed_der = PrivateKeyDer::from_pem_slice(&raw_pem).map_err(|err| {
                format!(
                    "malformed PEM in ACME account key `{}`: {err}",
                    path.display()
                )
            })?;
            let PrivateKeyDer::Pkcs8(pkcs8) = parsed_der else {
                return Err(format!(
                    "ACME account key `{}` must be PKCS#8 ECDSA P-256",
                    path.display()
                ));
            };
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.secret_pkcs8_der(),
            )
            .map_err(|err| format!("invalid P-256 PKCS#8 ACME account key: {err}"))?;
            return Self::from_key_pair(key_pair);
        }

        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|err| format!("failed generating P-256 ACME account key: {err}"))?;
        let pem_text = encode_pkcs8_pem(pkcs8_doc.as_ref());
        write_atomic_with_mode(path, pem_text.as_bytes(), AtomicFileMode::Strict0600).map_err(
            |err| {
                format!(
                    "failed persisting ACME account key `{}`: {err}",
                    path.display()
                )
            },
        )?;
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_doc.as_ref())
                .map_err(|err| format!("failed loading generated P-256 ACME key: {err}"))?;
        Self::from_key_pair(key_pair)
    }

    #[expect(
        clippy::similar_names,
        reason = "standard RFC 7517 / SEC1 elliptic-curve point coordinates (x, y)"
    )]
    fn from_key_pair(key_pair: EcdsaKeyPair) -> Result<Self, String> {
        let pub_bytes = key_pair.public_key().as_ref();
        let Some((&0x04, coords)) = pub_bytes.split_first() else {
            return Err(String::from(
                "unexpected ECDSA P-256 public key point encoding",
            ));
        };
        let Some((x_bytes, rest)) = coords.split_first_chunk::<32>() else {
            return Err(String::from("truncated ECDSA P-256 X coordinate"));
        };
        let Some(y_bytes) = rest.first_chunk::<32>() else {
            return Err(String::from("truncated ECDSA P-256 Y coordinate"));
        };

        let coord_x_encoded = URL_SAFE_NO_PAD.encode(x_bytes);
        let coord_y_encoded = URL_SAFE_NO_PAD.encode(y_bytes);

        // RFC 7638 §3.1 lexicographical member order for EC JWK: `crv`, `kty`, `x`, `y` (no whitespace).
        let canonical_jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{coord_x_encoded}","y":"{coord_y_encoded}"}}"#
        );
        let digest = Sha256::digest(canonical_jwk.as_bytes());
        let jwk_thumbprint = URL_SAFE_NO_PAD.encode(digest);

        Ok(Self {
            key_pair,
            coord_x_encoded,
            coord_y_encoded,
            jwk_thumbprint,
        })
    }

    /// Computes RFC 8555 §8.1 `keyAuthorization` (`<token>.<base64url(SHA-256(JWK))>`).
    #[must_use]
    pub(crate) fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.jwk_thumbprint)
    }

    /// Builds an RFC 8555 §6.2 `application/jose+json` Flattened JWS body.
    ///
    /// Pass `kid: None` on `newAccount` (embeds `jwk`) and `kid: Some(account_url)` on all
    /// subsequent requests. Pass `payload_json: None` for RFC 8555 §6.3 `POST-as-GET` (`payload: ""`).
    pub(crate) fn sign_flattened_jws(
        &self,
        target_url: &str,
        replay_nonce: &str,
        kid: Option<&str>,
        payload_json: Option<&str>,
    ) -> Result<String, String> {
        let protected_value = match kid {
            Some(account_url) => json!({
                "alg": "ES256",
                "kid": account_url,
                "nonce": replay_nonce,
                "url": target_url,
            }),
            None => json!({
                "alg": "ES256",
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": self.coord_x_encoded,
                    "y": self.coord_y_encoded,
                },
                "nonce": replay_nonce,
                "url": target_url,
            }),
        };
        let protected_bytes =
            serde_json::to_vec(&protected_value).map_err(|err| err.to_string())?;
        let protected_b64 = URL_SAFE_NO_PAD.encode(protected_bytes);
        let payload_b64 = match payload_json {
            Some(raw_payload) => URL_SAFE_NO_PAD.encode(raw_payload.as_bytes()),
            None => String::new(),
        };

        let signing_input = format!("{protected_b64}.{payload_b64}");
        let rng = SystemRandom::new();
        let signature = self
            .key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|err| format!("ACME JWS ES256 signing failed: {err}"))?;
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature.as_ref());

        serde_json::to_string(&json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
        .map_err(|err| err.to_string())
    }
}

fn encode_pkcs8_pem(der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + 96));
    out.push_str("-----BEGIN PRIVATE KEY-----\n");
    let mut offset = 0_usize;
    while let Some(chunk) = b64.get(offset..) {
        if chunk.is_empty() {
            break;
        }
        let line = chunk.get(..64).unwrap_or(chunk);
        out.push_str(line);
        out.push('\n');
        offset = offset.saturating_add(line.len());
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}
