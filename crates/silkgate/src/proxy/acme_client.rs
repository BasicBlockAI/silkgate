//! RFC 8555 (`ACME v2`) certificate issuance & renewal backed by [`instant_acme`], supporting
//! `HTTP-01` / `TLS-ALPN-01` challenge fulfillment, SSRF-guarded CA transport, seamless `0600`
//! PKCS#8 PEM `account.key` persistence, and crash-safe certificate bundle storage.

use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use dashmap::DashMap;
use http::{Request, Uri};
use http_body_util::{BodyExt as _, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, Error as AcmeError,
    HttpClient, Identifier, Key, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use super::acme_cert::{
    build_tls_alpn_01_server_config, generate_domain_csr_and_private_key,
    load_certified_key_from_pem_bytes,
};
use super::http_fetch::SsrfSafeDnsResolver;
use crate::config::atomic_fs::{AtomicFileMode, write_atomic_with_mode};
use crate::config::validate::{is_allowed_remote_feed_uri_with_loopback, is_loopback_feed_uri};
use crate::core::acme_domain::ParsedLeafCertMeta;

const MAX_ACME_RESPONSE_BYTES: usize = 256 * 1024;
const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const ACME_RETRY_POLICY: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_millis(250))
    .backoff(1.5)
    .timeout(Duration::from_secs(30));

type AcmeHyperClient =
    Client<HttpsConnector<HttpConnector<SsrfSafeDnsResolver>>, BodyWrapper<Bytes>>;

/// SSRF-guarded, timeout- and body-size-bounded [`instant_acme::HttpClient`] adapter.
struct SsrfGuardedAcmeHttpClient {
    inner: AcmeHyperClient,
    allow_loopback: bool,
}

impl SsrfGuardedAcmeHttpClient {
    fn new(allow_loopback: bool) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut connector = HttpConnector::new_with_resolver(SsrfSafeDnsResolver);
        connector.enforce_http(false);
        connector.set_nodelay(true);

        let https = HttpsConnectorBuilder::new()
            .with_native_roots()
            .unwrap_or_else(|_| {
                HttpsConnectorBuilder::new().with_tls_config(
                    rustls::ClientConfig::builder()
                        .with_root_certificates(rustls::RootCertStore::empty())
                        .with_no_client_auth(),
                )
            })
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(connector);

        Self {
            inner: Client::builder(TokioExecutor::new()).build(https),
            allow_loopback,
        }
    }
}

impl HttpClient for SsrfGuardedAcmeHttpClient {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, AcmeError>> + Send>> {
        let allow_loopback = self.allow_loopback;
        let uri = req.uri().clone();
        let client = self.inner.clone();
        Box::pin(async move {
            if !is_allowed_remote_feed_uri_with_loopback(&uri, allow_loopback) {
                return Err(AcmeError::Other(
                    format!("blocked unsafe ACME endpoint URL `{uri}`").into(),
                ));
            }
            let (parts, body_bytes) = tokio::time::timeout(ACME_HTTP_TIMEOUT, async move {
                let response = client
                    .request(req)
                    .await
                    .map_err(|err| AcmeError::Other(Box::new(err)))?;
                let (parts, incoming) = response.into_parts();
                let collected = Limited::new(incoming, MAX_ACME_RESPONSE_BYTES)
                    .collect()
                    .await
                    .map_err(AcmeError::Other)?;
                Ok::<_, AcmeError>((parts, collected.to_bytes()))
            })
            .await
            .map_err(|_| {
                AcmeError::Other(format!("ACME HTTP request to `{uri}` timed out after 15s").into())
            })??;
            Ok(BytesResponse {
                parts,
                body: Box::new(body_bytes),
            })
        })
    }
}

/// Shared ephemeral challenge tables wired to the `:80` `HTTP-01` responder and `:443` `TLS-ALPN-01` acceptor.
pub(crate) struct ActiveChallengeMap<'a> {
    pub(crate) http01_tokens: &'a DashMap<String, String>,
    pub(crate) alpn01_configs: &'a DashMap<String, Arc<RustlsServerConfig>>,
    pub(crate) prefer_http01: bool,
}

struct EphemeralChallengeGuard<'a> {
    http01_tokens: &'a DashMap<String, String>,
    alpn01_configs: &'a DashMap<String, Arc<RustlsServerConfig>>,
    registered_tokens: Vec<String>,
    registered_domain: String,
}

impl Drop for EphemeralChallengeGuard<'_> {
    fn drop(&mut self) {
        for tok in self.registered_tokens.drain(..) {
            self.http01_tokens.remove(&tok);
        }
        self.alpn01_configs.remove(&self.registered_domain);
    }
}

/// Validated, newly issued ACME certificate bundle persisted under `<acme_storage_dir>/certs/`.
pub(crate) struct IssuedDomainBundle {
    pub(crate) certified_key: Arc<CertifiedKey>,
    pub(crate) meta: ParsedLeafCertMeta,
}

/// Parameters for a single RFC 8555 domain certificate issuance or renewal run.
pub(crate) struct IssueCertParams<'a> {
    pub(crate) directory_url: &'a str,
    pub(crate) contact_email: Option<&'a str>,
    pub(crate) storage_dir: &'a Path,
    pub(crate) domain: &'a str,
    pub(crate) challenges: ActiveChallengeMap<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengePreference {
    PreferHttp01,
    PreferAlpn01,
    ForceAlpn01,
}

/// Executes a full RFC 8555 ACME v2 certificate order for `params.domain` via [`instant_acme`]
/// and atomically persists `<storage_dir>/certs/<domain>.{bundle.pem,crt,key}` (`0600`).
pub(crate) async fn issue_domain_certificate(
    params: IssueCertParams<'_>,
) -> Result<IssuedDomainBundle, String> {
    let dir_uri = Uri::from_str(params.directory_url).map_err(|err| {
        format!(
            "invalid ACME directory URL `{}`: {err}",
            params.directory_url
        )
    })?;
    let allow_loopback = is_loopback_feed_uri(&dir_uri);
    if !is_allowed_remote_feed_uri_with_loopback(&dir_uri, allow_loopback) {
        return Err(format!(
            "blocked unsafe ACME directory URL `{}`",
            params.directory_url
        ));
    }

    let account = load_or_register_acme_account(
        params.storage_dir,
        params.directory_url,
        params.contact_email,
        allow_loopback,
    )
    .await?;

    let initial_pref = if params.challenges.prefer_http01 {
        ChallengePreference::PreferHttp01
    } else {
        ChallengePreference::PreferAlpn01
    };

    let mut order = match authorize_and_wait_order_ready(
        &account,
        params.domain,
        &params.challenges,
        initial_pref,
    )
    .await
    {
        Ok(ready_order) => ready_order,
        Err((first_err, true)) if initial_pref == ChallengePreference::PreferHttp01 => {
            // Cloud firewalls occasionally leave external TCP :80 closed while :443 is open even
            // though SilkGate bound :80 locally; fall back to a fresh TLS-ALPN-01 (:443) order.
            authorize_and_wait_order_ready(
                &account,
                params.domain,
                &params.challenges,
                ChallengePreference::ForceAlpn01,
            )
            .await
            .map_err(|(alpn_err, _)| {
                format!("{first_err}; TLS-ALPN-01 fallback also failed: {alpn_err}")
            })?
        }
        Err((err, _)) => return Err(err),
    };

    let (csr_der, leaf_key_pem) = generate_domain_csr_and_private_key(params.domain)?;
    if order.state().status == OrderStatus::Ready {
        order.finalize_csr(&csr_der).await.map_err(|err| {
            format!(
                "ACME CSR finalization failed for `{}`: {err}",
                params.domain
            )
        })?;
    }

    let cert_pem =
        if order.state().status == OrderStatus::Valid && order.state().certificate.is_some() {
            order
                .certificate()
                .await
                .map_err(|err| {
                    format!(
                        "ACME certificate download failed for `{}`: {err}",
                        params.domain
                    )
                })?
                .ok_or_else(|| {
                    format!(
                        "ACME order for `{}` yielded no certificate chain",
                        params.domain
                    )
                })?
        } else {
            order
                .poll_certificate(&ACME_RETRY_POLICY)
                .await
                .map_err(|err| {
                    format!(
                        "ACME certificate polling failed for `{}`: {err}",
                        params.domain
                    )
                })?
        };

    let cert_pem_bytes = cert_pem.as_bytes();
    let (certified_key, meta) =
        load_certified_key_from_pem_bytes(cert_pem_bytes, leaf_key_pem.as_bytes())?;
    if !meta.covers_domain(params.domain) {
        return Err(format!(
            "ACME certificate returned by CA does not cover requested domain `{}`",
            params.domain
        ));
    }

    persist_issued_domain_files(
        params.storage_dir,
        params.directory_url,
        params.domain,
        cert_pem_bytes,
        &leaf_key_pem,
    )?;

    Ok(IssuedDomainBundle {
        certified_key,
        meta,
    })
}

async fn load_or_register_acme_account(
    storage_dir: &Path,
    directory_url: &str,
    contact_email: Option<&str>,
    allow_loopback: bool,
) -> Result<Account, String> {
    let account_key_path = storage_dir.join("account.key");
    let builder =
        Account::builder_with_http(Box::new(SsrfGuardedAcmeHttpClient::new(allow_loopback)));

    let mailto = contact_email
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|email| {
            if email.starts_with("mailto:") {
                email.to_owned()
            } else {
                format!("mailto:{email}")
            }
        });
    let contacts: Vec<&str> = mailto.as_deref().into_iter().collect();

    let (key, pkcs8_der) = if account_key_path.is_file() {
        let raw_pem = Zeroizing::new(fs::read(&account_key_path).map_err(|err| {
            format!(
                "failed reading ACME account key `{}`: {err}",
                account_key_path.display()
            )
        })?);
        let parsed_der = PrivateKeyDer::from_pem_slice(&raw_pem).map_err(|err| {
            format!(
                "malformed PEM in ACME account key `{}`: {err}",
                account_key_path.display()
            )
        })?;
        let PrivateKeyDer::Pkcs8(pkcs8) = parsed_der else {
            return Err(format!(
                "ACME account key `{}` must be PKCS#8 ECDSA P-256",
                account_key_path.display()
            ));
        };
        let key = Key::from_pkcs8_der(pkcs8.clone_key())
            .map_err(|err| format!("invalid P-256 PKCS#8 ACME account key: {err}"))?;
        (key, pkcs8)
    } else {
        let (key, pkcs8_der) = Key::generate_pkcs8()
            .map_err(|err| format!("failed generating ACME P-256 key: {err}"))?;
        let pem_text = encode_pkcs8_pem(pkcs8_der.secret_pkcs8_der());
        write_atomic_with_mode(
            &account_key_path,
            pem_text.as_bytes(),
            AtomicFileMode::Strict0600,
        )
        .map_err(|err| {
            format!(
                "failed persisting ACME account key `{}`: {err}",
                account_key_path.display()
            )
        })?;
        (key, pkcs8_der)
    };

    let (account, _) = builder
        .create_from_key(
            (key, PrivateKeyDer::Pkcs8(pkcs8_der)),
            directory_url.to_owned(),
        )
        .await
        .map_err(|err| format!("ACME account lookup/registration failed: {err}"))?;

    if !contacts.is_empty() {
        account
            .update_contacts(&contacts)
            .await
            .map_err(|err| format!("ACME account contact update failed: {err}"))?;
    }
    Ok(account)
}

async fn authorize_and_wait_order_ready(
    account: &Account,
    domain: &str,
    challenges: &ActiveChallengeMap<'_>,
    preference: ChallengePreference,
) -> Result<Order, (String, bool)> {
    let identifiers = [Identifier::Dns(domain.to_owned())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|err| {
            (
                format!("ACME `newOrder` failed for `{domain}`: {err}"),
                false,
            )
        })?;

    let mut guard = EphemeralChallengeGuard {
        http01_tokens: challenges.http01_tokens,
        alpn01_configs: challenges.alpn01_configs,
        registered_tokens: Vec::new(),
        registered_domain: domain.to_owned(),
    };
    let mut can_fallback_to_alpn = false;
    let mut selected_label = "tls-alpn-01";

    {
        let mut authorizations = order.authorizations();
        while let Some(authz_res) = authorizations.next().await {
            let mut authz = authz_res.map_err(|err| {
                (
                    format!("failed fetching ACME authorization for `{domain}`: {err}"),
                    false,
                )
            })?;
            if authz.status == AuthorizationStatus::Valid {
                continue;
            }
            if authz.status != AuthorizationStatus::Pending {
                return Err((
                    format!(
                        "ACME authorization for `{domain}` is in unexpected state `{:?}`",
                        authz.status
                    ),
                    false,
                ));
            }

            let has_http = authz
                .challenges
                .iter()
                .any(|c| c.r#type == ChallengeType::Http01);
            let has_alpn = authz
                .challenges
                .iter()
                .any(|c| c.r#type == ChallengeType::TlsAlpn01);

            let chosen_type = match preference {
                ChallengePreference::PreferHttp01 if has_http => ChallengeType::Http01,
                ChallengePreference::PreferHttp01
                | ChallengePreference::PreferAlpn01
                | ChallengePreference::ForceAlpn01
                    if has_alpn =>
                {
                    ChallengeType::TlsAlpn01
                }
                ChallengePreference::PreferAlpn01 if has_http => ChallengeType::Http01,
                _ => {
                    return Err((
                        format!(
                            "ACME CA offered no compatible `http-01` / `tls-alpn-01` challenge for `{domain}`"
                        ),
                        false,
                    ));
                }
            };
            if chosen_type == ChallengeType::Http01 {
                selected_label = "http-01";
                if has_alpn {
                    can_fallback_to_alpn = true;
                }
            } else {
                selected_label = "tls-alpn-01";
            }

            let mut chosen_handle = authz.challenge(chosen_type.clone()).ok_or_else(|| {
                (
                    format!("selected ACME challenge disappeared for `{domain}`"),
                    can_fallback_to_alpn,
                )
            })?;
            let key_auth = chosen_handle.key_authorization().as_str().to_owned();
            if chosen_type == ChallengeType::Http01 {
                if challenges.http01_tokens.len() < 256 {
                    let token = chosen_handle.token.clone();
                    challenges.http01_tokens.insert(token.clone(), key_auth);
                    guard.registered_tokens.push(token);
                }
            } else if challenges.alpn01_configs.len() < 256 {
                let alpn_cfg = build_tls_alpn_01_server_config(domain, &key_auth)
                    .map_err(|err| (err, can_fallback_to_alpn))?;
                challenges
                    .alpn01_configs
                    .insert(domain.to_owned(), alpn_cfg);
            }

            chosen_handle.set_ready().await.map_err(|err| {
                (
                    format!(
                        "ACME `{selected_label}` challenge trigger failed for `{domain}`: {err}"
                    ),
                    can_fallback_to_alpn,
                )
            })?;
        }
    }

    if matches!(
        order.state().status,
        OrderStatus::Ready | OrderStatus::Valid
    ) {
        return Ok(order);
    }

    match order.poll_ready(&ACME_RETRY_POLICY).await {
        Ok(OrderStatus::Ready | OrderStatus::Valid) => Ok(order),
        Ok(OrderStatus::Invalid) => {
            let detail = extract_failed_challenge_detail(&mut order).await;
            Err((
                format!("challenge `{selected_label}` failed for `{domain}`: {detail}"),
                can_fallback_to_alpn,
            ))
        }
        Ok(other) => Err((
            format!("ACME order for `{domain}` stopped in state `{other:?}`"),
            can_fallback_to_alpn,
        )),
        Err(err) => Err((
            format!("ACME `{selected_label}` validation failed for `{domain}`: {err}"),
            can_fallback_to_alpn,
        )),
    }
}

async fn extract_failed_challenge_detail(order: &mut Order) -> String {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authz)) = authorizations.next().await {
        if let Ok(refreshed) = authz.refresh().await {
            for chal in &refreshed.challenges {
                if let Some(err) = &chal.error
                    && let Some(detail) = err.detail.as_deref()
                    && !detail.is_empty()
                {
                    return detail.to_owned();
                }
            }
        }
    }
    String::from("domain challenge failed (check DNS A/AAAA records and ports 80/443)")
}

fn encode_pkcs8_pem(der_bytes: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der_bytes));
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + 96));
    out.push_str("-----BEGIN PRIVATE KEY-----\n");
    let mut offset = 0_usize;
    while offset < b64.len() {
        let end = (offset + 64).min(b64.len());
        if let Some(chunk) = b64.get(offset..end) {
            out.push_str(chunk);
            out.push('\n');
        }
        offset = end;
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

fn persist_issued_domain_files(
    storage_dir: &Path,
    directory_url: &str,
    domain: &str,
    cert_pem_bytes: &[u8],
    leaf_key_pem: &str,
) -> Result<(), String> {
    let certs_dir = storage_dir.join("certs");
    let bundle_path = certs_dir.join(format!("{domain}.bundle.pem"));
    let cert_path = certs_dir.join(format!("{domain}.crt"));
    let key_path = certs_dir.join(format!("{domain}.key"));
    let ca_marker_path = storage_dir.join("ca_directory.txt");

    let mut combined_bundle = Zeroizing::new(Vec::with_capacity(
        cert_pem_bytes.len() + leaf_key_pem.len() + 2,
    ));
    combined_bundle.extend_from_slice(cert_pem_bytes);
    if !combined_bundle.ends_with(b"\n") {
        combined_bundle.push(b'\n');
    }
    combined_bundle.extend_from_slice(leaf_key_pem.as_bytes());

    write_atomic_with_mode(&bundle_path, &combined_bundle, AtomicFileMode::Strict0600)
        .map_err(|err| format!("failed persisting `{}`: {err}", bundle_path.display()))?;
    write_atomic_with_mode(
        &key_path,
        leaf_key_pem.as_bytes(),
        AtomicFileMode::Strict0600,
    )
    .map_err(|err| format!("failed persisting `{}`: {err}", key_path.display()))?;
    write_atomic_with_mode(&cert_path, cert_pem_bytes, AtomicFileMode::Strict0600)
        .map_err(|err| format!("failed persisting `{}`: {err}", cert_path.display()))?;
    write_atomic_with_mode(
        &ca_marker_path,
        directory_url.trim().as_bytes(),
        AtomicFileMode::Strict0600,
    )
    .map_err(|err| format!("failed persisting `{}`: {err}", ca_marker_path.display()))
}
