//! RFC 8555 (`ACME v2`) directory discovery, `Replay-Nonce` rotation, and signed JWS HTTP transport.

use std::str::FromStr as _;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt as _, Full, Limited};
use serde::Deserialize;
use serde_json::json;

use super::acme_jws::AcmeAccountKey;
use super::http_fetch::HttpsClient;
use crate::config::validate::is_allowed_remote_feed_uri_with_loopback;

const MAX_ACME_RESPONSE_BYTES: usize = 256 * 1024;
const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_field_names,
    reason = "exact RFC 8555 §7.1.1 ACME directory field names (newNonce, newAccount, newOrder)"
)]
pub(super) struct AcmeDirectory {
    pub(super) new_nonce: String,
    pub(super) new_account: String,
    pub(super) new_order: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AcmeOrder {
    pub(super) status: String,
    #[serde(default)]
    pub(super) authorizations: Vec<String>,
    pub(super) finalize: String,
    #[serde(default)]
    pub(super) certificate: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AcmeAuthorization {
    pub(super) status: String,
    #[serde(default)]
    pub(super) challenges: Vec<AcmeChallengeDesc>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AcmeChallengeDesc {
    #[serde(rename = "type")]
    pub(super) challenge_type: String,
    pub(super) url: String,
    pub(super) token: String,
    #[serde(default)]
    pub(super) error: Option<AcmeProblem>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AcmeProblem {
    #[serde(rename = "type", default)]
    pub(super) problem_type: String,
    #[serde(default)]
    pub(super) detail: String,
}

pub(super) struct AcmeSession<'a> {
    pub(super) client: &'a HttpsClient,
    pub(super) account_key: &'a AcmeAccountKey,
    pub(super) allow_loopback: bool,
    pub(super) directory: AcmeDirectory,
    pub(super) cached_nonce: Option<String>,
    pub(super) account_kid: Option<String>,
}

impl AcmeSession<'_> {
    pub(super) fn ensure_safe_url(&self, raw_url: &str) -> Result<Uri, String> {
        let uri = Uri::from_str(raw_url)
            .map_err(|err| format!("malformed ACME endpoint URL `{raw_url}`: {err}"))?;
        if !is_allowed_remote_feed_uri_with_loopback(&uri, self.allow_loopback) {
            return Err(format!("blocked unsafe ACME endpoint URL `{raw_url}`"));
        }
        Ok(uri)
    }

    pub(super) async fn register_or_fetch_account(
        &mut self,
        contact_email: Option<&str>,
    ) -> Result<(), String> {
        let payload = match contact_email.map(str::trim).filter(|e| !e.is_empty()) {
            Some(email) => json!({
                "termsOfServiceAgreed": true,
                "contact": [format!("mailto:{email}")],
            }),
            None => json!({
                "termsOfServiceAgreed": true,
            }),
        }
        .to_string();
        let new_acct_url = self.directory.new_account.clone();
        let (status, headers, bytes) = self
            .signed_post_inner(&new_acct_url, None, Some(&payload), "application/json")
            .await?;
        if !status.is_success() {
            return Err(format_acme_http_error("newAccount", status, &bytes));
        }
        let kid = extract_location_header(&headers)
            .ok_or_else(|| String::from("ACME `newAccount` response missing `Location` header"))?;
        self.account_kid = Some(kid);
        Ok(())
    }

    pub(super) async fn fetch_order(&mut self, order_url: &str) -> Result<AcmeOrder, String> {
        let (status, _, bytes) = self
            .signed_post(order_url, None, "application/json")
            .await?;
        if !status.is_success() {
            return Err(format_acme_http_error("order poll", status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|err| format!("malformed ACME order JSON: {err}"))
    }

    pub(super) async fn signed_post(
        &mut self,
        url: &str,
        payload_json: Option<&str>,
        accept: &str,
    ) -> Result<(StatusCode, HeaderMap, Bytes), String> {
        let kid = self
            .account_kid
            .clone()
            .ok_or_else(|| String::from("ACME account `kid` not initialized"))?;
        self.signed_post_inner(url, Some(&kid), payload_json, accept)
            .await
    }

    async fn signed_post_inner(
        &mut self,
        url: &str,
        kid: Option<&str>,
        payload_json: Option<&str>,
        accept: &str,
    ) -> Result<(StatusCode, HeaderMap, Bytes), String> {
        let uri = self.ensure_safe_url(url)?;
        for attempt in 0..2 {
            let nonce = match self.cached_nonce.take() {
                Some(n) => n,
                None => self.fetch_fresh_nonce().await?,
            };
            let jws_body = self
                .account_key
                .sign_flattened_jws(url, &nonce, kid, payload_json)?;
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri.clone())
                .header(
                    header::USER_AGENT,
                    concat!("SilkGate/", env!("CARGO_PKG_VERSION")),
                )
                .header(header::CONTENT_TYPE, "application/jose+json")
                .header(header::ACCEPT, accept)
                .body(Full::new(Bytes::from(jws_body)))
                .map_err(|err| err.to_string())?;
            let (status, headers, body) = request_with_bounded_body(self.client, req, url).await?;
            if let Some(next_nonce) = extract_replay_nonce(&headers) {
                self.cached_nonce = Some(next_nonce);
            }

            if attempt == 0 && status == StatusCode::BAD_REQUEST && is_bad_nonce_problem(&body) {
                continue;
            }
            return Ok((status, headers, body));
        }
        Err(format!("ACME CA rejected Replay-Nonce twice at `{url}`"))
    }

    async fn fetch_fresh_nonce(&self) -> Result<String, String> {
        let uri = self.ensure_safe_url(&self.directory.new_nonce)?;
        for method in [Method::HEAD, Method::GET] {
            let req = Request::builder()
                .method(method)
                .uri(uri.clone())
                .header(
                    header::USER_AGENT,
                    concat!("SilkGate/", env!("CARGO_PKG_VERSION")),
                )
                .body(Full::new(Bytes::new()))
                .map_err(|err| err.to_string())?;
            let (_, headers, _) = request_with_bounded_body(self.client, req, "newNonce").await?;
            if let Some(nonce) = extract_replay_nonce(&headers) {
                return Ok(nonce);
            }
        }
        Err(String::from(
            "ACME `newNonce` endpoint did not return a `Replay-Nonce` header",
        ))
    }
}

async fn request_with_bounded_body(
    client: &HttpsClient,
    req: Request<Full<Bytes>>,
    label: &str,
) -> Result<(StatusCode, HeaderMap, Bytes), String> {
    tokio::time::timeout(ACME_HTTP_TIMEOUT, async {
        let resp = client
            .request(req)
            .await
            .map_err(|err| format!("HTTPS error contacting ACME CA ({label}): {err}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = Limited::new(resp.into_body(), MAX_ACME_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| format!("failed reading ACME CA response ({label}): {err}"))?
            .to_bytes();
        Ok((status, headers, body))
    })
    .await
    .map_err(|_| format!("timeout contacting ACME CA ({label})"))?
}

pub(super) async fn fetch_directory(
    client: &HttpsClient,
    directory_url: &str,
    allow_loopback: bool,
) -> Result<AcmeDirectory, String> {
    let uri = Uri::from_str(directory_url)
        .map_err(|err| format!("invalid ACME directory URL `{directory_url}`: {err}"))?;
    if !is_allowed_remote_feed_uri_with_loopback(&uri, allow_loopback) {
        return Err(format!(
            "blocked unsafe ACME directory URL `{directory_url}`"
        ));
    }
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(
            header::USER_AGENT,
            concat!("SilkGate/", env!("CARGO_PKG_VERSION")),
        )
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))
        .map_err(|err| err.to_string())?;
    let (status, _, bytes) = request_with_bounded_body(client, req, directory_url).await?;
    if !status.is_success() {
        return Err(format_acme_http_error("directory", status, &bytes));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| format!("malformed ACME directory JSON from `{directory_url}`: {err}"))
}

fn extract_replay_nonce(headers: &HeaderMap) -> Option<String> {
    headers
        .get("replay-nonce")
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(super) fn extract_location_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::LOCATION)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn is_bad_nonce_problem(body: &[u8]) -> bool {
    serde_json::from_slice::<AcmeProblem>(body)
        .is_ok_and(|prob| prob.problem_type.ends_with(":badNonce"))
}

pub(super) fn format_acme_http_error(step: &str, status: StatusCode, body: &[u8]) -> String {
    if let Ok(prob) = serde_json::from_slice::<AcmeProblem>(body)
        && !prob.detail.is_empty()
    {
        return format!("ACME {step} HTTP {status}: {}", prob.detail);
    }
    format!("ACME {step} failed with HTTP {status}")
}
