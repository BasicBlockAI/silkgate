//! RFC 8555 (`ACME v2`) order orchestration, `HTTP-01` / `TLS-ALPN-01` challenge fulfillment,
//! CSR finalization, and crash-safe `0600` certificate chain persistence.

use std::path::Path;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use http::Uri;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::sign::CertifiedKey;
use serde_json::json;
use zeroize::Zeroizing;

use super::acme_cert::{
    build_tls_alpn_01_server_config, generate_domain_csr_and_private_key,
    load_certified_key_from_pem_bytes,
};
use super::acme_jws::AcmeAccountKey;
use super::acme_session::{
    AcmeAuthorization, AcmeOrder, AcmeSession, extract_location_header, fetch_directory,
    format_acme_http_error,
};
use super::http_fetch::build_https_client;
use crate::config::atomic_fs::{AtomicFileMode, write_atomic_with_mode};
use crate::config::validate::{is_allowed_remote_feed_uri_with_loopback, is_loopback_feed_uri};
use crate::core::acme_domain::ParsedLeafCertMeta;

const MAX_POLL_ATTEMPTS: usize = 30;
const POLL_INTERVAL: Duration = Duration::from_millis(1_000);

/// Shared ephemeral challenge tables wired to the `:80` `HTTP-01` responder and `:443` `TLS-ALPN-01` acceptor.
pub(crate) struct ActiveChallengeMap<'a> {
    pub(crate) http01_tokens: &'a DashMap<String, String>,
    pub(crate) alpn01_configs: &'a DashMap<String, Arc<RustlsServerConfig>>,
    pub(crate) prefer_http01: bool,
}

struct EphemeralChallengeGuard<'a> {
    http01_tokens: &'a DashMap<String, String>,
    alpn01_configs: &'a DashMap<String, Arc<RustlsServerConfig>>,
    registered_token: Option<String>,
    registered_domain: String,
}

impl Drop for EphemeralChallengeGuard<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.registered_token.take() {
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

/// Executes a full RFC 8555 ACME v2 certificate order for `params.domain` and atomically persists
/// `<storage_dir>/certs/<domain>.{bundle.pem,crt,key}` (`0600`).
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

    let account_key_path = params.storage_dir.join("account.key");
    let account_key = AcmeAccountKey::load_or_create(&account_key_path)?;
    let client = build_https_client();
    let mut session = AcmeSession {
        client: &client,
        account_key: &account_key,
        allow_loopback,
        directory: fetch_directory(&client, params.directory_url, allow_loopback).await?,
        cached_nonce: None,
        account_kid: None,
    };

    session
        .register_or_fetch_account(params.contact_email)
        .await?;

    let initial_pref = if params.challenges.prefer_http01 {
        ChallengePreference::PreferHttp01
    } else {
        ChallengePreference::PreferAlpn01
    };
    let (order_url, mut order) = match open_and_authorize_order(
        &mut session,
        params.domain,
        &params.challenges,
        initial_pref,
    )
    .await
    {
        Ok(ready) => ready,
        Err((first_err, true)) if initial_pref == ChallengePreference::PreferHttp01 => {
            // Cloud firewalls occasionally leave external TCP :80 closed while :443 is open even
            // though SilkGate bound :80 locally; fall back to a fresh TLS-ALPN-01 (:443) order.
            open_and_authorize_order(
                &mut session,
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

    // Poll order until `"ready"` (or already `"valid"`):
    for _ in 0..MAX_POLL_ATTEMPTS {
        if order.status == "ready" || order.status == "valid" {
            break;
        }
        if order.status == "invalid" {
            return Err(format!(
                "ACME order for `{}` entered `invalid` state",
                params.domain
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
        order = session.fetch_order(&order_url).await?;
    }
    if order.status != "ready" && order.status != "valid" {
        return Err(format!(
            "timed out waiting for ACME order readiness on `{}` (status `{}`)",
            params.domain, order.status
        ));
    }

    let (csr_der, leaf_key_pem) = generate_domain_csr_and_private_key(params.domain)?;
    if order.status == "ready" {
        let finalize_payload = json!({
            "csr": URL_SAFE_NO_PAD.encode(&csr_der)
        })
        .to_string();
        let (fin_status, _, fin_bytes) = session
            .signed_post(&order.finalize, Some(&finalize_payload), "application/json")
            .await?;
        if !fin_status.is_success() {
            return Err(format_acme_http_error("finalize", fin_status, &fin_bytes));
        }
        if let Ok(updated) = serde_json::from_slice::<AcmeOrder>(&fin_bytes) {
            order = updated;
        }
    }

    for _ in 0..MAX_POLL_ATTEMPTS {
        if order.status == "valid" && order.certificate.is_some() {
            break;
        }
        if order.status == "invalid" {
            return Err(format!(
                "ACME CSR finalization failed for `{}`",
                params.domain
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
        order = session.fetch_order(&order_url).await?;
    }
    let cert_url = order.certificate.ok_or_else(|| {
        format!(
            "ACME order for `{}` did not yield a `certificate` download URL",
            params.domain
        )
    })?;

    let (cert_status, _, cert_pem_bytes) = session
        .signed_post(&cert_url, None, "application/pem-certificate-chain")
        .await?;
    if !cert_status.is_success() {
        return Err(format_acme_http_error(
            "certificate download",
            cert_status,
            &cert_pem_bytes,
        ));
    }

    let (certified_key, meta) =
        load_certified_key_from_pem_bytes(&cert_pem_bytes, leaf_key_pem.as_bytes())?;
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
        &cert_pem_bytes,
        &leaf_key_pem,
    )?;

    Ok(IssuedDomainBundle {
        certified_key,
        meta,
    })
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

async fn open_and_authorize_order(
    session: &mut AcmeSession<'_>,
    domain: &str,
    challenges: &ActiveChallengeMap<'_>,
    preference: ChallengePreference,
) -> Result<(String, AcmeOrder), (String, bool)> {
    let order_payload = json!({
        "identifiers": [{ "type": "dns", "value": domain }]
    })
    .to_string();
    let new_order_url = session.directory.new_order.clone();
    let (order_status, order_headers, order_bytes) = session
        .signed_post(&new_order_url, Some(&order_payload), "application/json")
        .await
        .map_err(|err| (err, false))?;
    if !order_status.is_success() {
        return Err((
            format_acme_http_error("newOrder", order_status, &order_bytes),
            false,
        ));
    }
    let order_url = extract_location_header(&order_headers).ok_or_else(|| {
        (
            String::from("ACME `newOrder` response missing `Location` header"),
            false,
        )
    })?;
    let order: AcmeOrder = serde_json::from_slice(&order_bytes)
        .map_err(|err| (format!("malformed ACME order JSON: {err}"), false))?;

    for authz_url in &order.authorizations {
        fulfill_authorization(session, authz_url, domain, challenges, preference).await?;
    }
    Ok((order_url, order))
}

async fn fulfill_authorization(
    session: &mut AcmeSession<'_>,
    authz_url: &str,
    domain: &str,
    challenges: &ActiveChallengeMap<'_>,
    preference: ChallengePreference,
) -> Result<(), (String, bool)> {
    session
        .ensure_safe_url(authz_url)
        .map_err(|err| (err, false))?;
    let (status, _, bytes) = session
        .signed_post(authz_url, None, "application/json")
        .await
        .map_err(|err| (err, false))?;
    if !status.is_success() {
        return Err((
            format_acme_http_error("authorization", status, &bytes),
            false,
        ));
    }
    let authz: AcmeAuthorization = serde_json::from_slice(&bytes)
        .map_err(|err| (format!("malformed ACME authorization JSON: {err}"), false))?;
    if authz.status == "valid" {
        return Ok(());
    }

    let http_chal = authz
        .challenges
        .iter()
        .find(|c| c.challenge_type == "http-01");
    let alpn_chal = authz
        .challenges
        .iter()
        .find(|c| c.challenge_type == "tls-alpn-01");
    let selected = match preference {
        ChallengePreference::PreferHttp01 => http_chal.or(alpn_chal),
        ChallengePreference::PreferAlpn01 => alpn_chal.or(http_chal),
        ChallengePreference::ForceAlpn01 => alpn_chal,
    }
    .ok_or_else(|| {
        (
            format!(
                "ACME CA offered no compatible `http-01` / `tls-alpn-01` challenge for `{domain}`"
            ),
            false,
        )
    })?;
    let can_fallback_to_alpn = selected.challenge_type == "http-01" && alpn_chal.is_some();

    session
        .ensure_safe_url(&selected.url)
        .map_err(|err| (err, can_fallback_to_alpn))?;
    let mut guard = EphemeralChallengeGuard {
        http01_tokens: challenges.http01_tokens,
        alpn01_configs: challenges.alpn01_configs,
        registered_token: None,
        registered_domain: domain.to_owned(),
    };

    if let Some(h01) = http_chal
        && challenges.http01_tokens.len() < 256
    {
        let key_auth = session.account_key.key_authorization(&h01.token);
        challenges.http01_tokens.insert(h01.token.clone(), key_auth);
        guard.registered_token = Some(h01.token.clone());
    }
    if let Some(a01) = alpn_chal
        && challenges.alpn01_configs.len() < 256
    {
        let key_auth = session.account_key.key_authorization(&a01.token);
        let alpn_cfg = build_tls_alpn_01_server_config(domain, &key_auth)
            .map_err(|err| (err, can_fallback_to_alpn))?;
        challenges
            .alpn01_configs
            .insert(domain.to_owned(), alpn_cfg);
    }

    let (trig_status, _, trig_bytes) = session
        .signed_post(&selected.url, Some("{}"), "application/json")
        .await
        .map_err(|err| (err, can_fallback_to_alpn))?;
    if !trig_status.is_success() {
        return Err((
            format_acme_http_error("challenge trigger", trig_status, &trig_bytes),
            can_fallback_to_alpn,
        ));
    }

    for _ in 0..MAX_POLL_ATTEMPTS {
        tokio::time::sleep(POLL_INTERVAL).await;
        let (poll_status, _, poll_bytes) = session
            .signed_post(authz_url, None, "application/json")
            .await
            .map_err(|err| (err, can_fallback_to_alpn))?;
        if !poll_status.is_success() {
            return Err((
                format_acme_http_error("authorization poll", poll_status, &poll_bytes),
                can_fallback_to_alpn,
            ));
        }
        let polled: AcmeAuthorization = serde_json::from_slice(&poll_bytes).map_err(|err| {
            (
                format!("malformed polled authorization JSON: {err}"),
                can_fallback_to_alpn,
            )
        })?;
        if polled.status == "valid" {
            drop(guard);
            return Ok(());
        }
        if polled.status == "invalid" {
            let detail = polled
                .challenges
                .iter()
                .find_map(|c| c.error.as_ref().map(|e| e.detail.as_str()))
                .filter(|d| !d.is_empty())
                .unwrap_or("domain challenge failed (check DNS A/AAAA records and ports 80/443)");
            return Err((
                format!(
                    "challenge `{}` failed for `{domain}`: {detail}",
                    selected.challenge_type
                ),
                can_fallback_to_alpn,
            ));
        }
    }
    Err((
        format!(
            "timed out waiting for CA validation on `{domain}` (`{}`)",
            selected.challenge_type
        ),
        can_fallback_to_alpn,
    ))
}
