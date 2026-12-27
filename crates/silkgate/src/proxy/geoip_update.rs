//! Zero-account public-domain (`PDDL v1.0`) `.mmdb` downloader with SHA-256 & header verification.

use std::fmt::Write as _;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use maxminddb::Reader;
use sha2::{Digest, Sha256};

use super::http_fetch::{
    HttpsClient, atomic_write_bytes, build_https_client, resolve_redirect_url,
};
use crate::config::GeoIpConfig;
use crate::config::validate::{is_allowed_remote_feed_uri_with_loopback, is_loopback_feed_uri};

/// Default PDDL v1.0 (`sapics/ip-location-db`) release base URL (`0` account or attribution required).
pub const DEFAULT_PUBLIC_MMDB_BASE_URL: &str =
    "https://github.com/sapics/ip-location-db/releases/download";

/// Maximum accepted `.mmdb` payload size (`64 MiB`) to prevent unbounded memory consumption.
const MAX_MMDB_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum HTTP `30x` redirect hops followed when fetching GitHub release assets.
const MAX_REDIRECT_HOPS: usize = 5;

/// Hard wall-clock deadline per `.mmdb` asset + checksum download (`60 seconds`).
const PER_ASSET_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Summary of an atomic `silkgate geoip update` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpUpdateReport {
    /// Bytes written to `geoip.asn_db_file`.
    pub asn_bytes: usize,
    /// Verified SHA-256 hex digest of `geoip.asn_db_file`.
    pub asn_sha256: String,
    /// Bytes written to `geoip.country_db_file`.
    pub country_bytes: usize,
    /// Verified SHA-256 hex digest of `geoip.country_db_file`.
    pub country_sha256: String,
}

/// Downloads, SHA-256-verifies, parses, and atomically installs `origin-asn.mmdb` and `user-country.mmdb`.
///
/// `base_url` defaults to [`DEFAULT_PUBLIC_MMDB_BASE_URL`] (`<base>/latest/<asset>` and
/// `<base>/checksum/<asset>.sha256`).
///
/// # Errors
///
/// Returns a descriptive error string on network failure, SHA-256 mismatch, invalid MMDB header, or I/O failure.
pub async fn update_public_mmdb_databases(
    config: &GeoIpConfig,
    base_url_override: Option<&str>,
) -> Result<GeoIpUpdateReport, String> {
    let base = base_url_override
        .unwrap_or(DEFAULT_PUBLIC_MMDB_BASE_URL)
        .trim_end_matches('/');
    let client = build_https_client();

    let asn_url = format!("{base}/latest/origin-asn.mmdb");
    let asn_sha_url = format!("{base}/checksum/origin-asn.mmdb.sha256");
    let (asn_bytes, asn_sha256) = tokio::time::timeout(
        PER_ASSET_DOWNLOAD_TIMEOUT,
        download_and_install_one(&client, &asn_url, &asn_sha_url, &config.asn_db_file),
    )
    .await
    .map_err(|_| format!("timed out after 60s downloading `{asn_url}`"))??;

    let country_url = format!("{base}/latest/user-country.mmdb");
    let country_sha_url = format!("{base}/checksum/user-country.mmdb.sha256");
    let (country_bytes, country_sha256) = tokio::time::timeout(
        PER_ASSET_DOWNLOAD_TIMEOUT,
        download_and_install_one(
            &client,
            &country_url,
            &country_sha_url,
            &config.country_db_file,
        ),
    )
    .await
    .map_err(|_| format!("timed out after 60s downloading `{country_url}`"))??;

    Ok(GeoIpUpdateReport {
        asn_bytes,
        asn_sha256,
        country_bytes,
        country_sha256,
    })
}

async fn download_and_install_one(
    client: &HttpsClient,
    mmdb_url: &str,
    sha256_url: &str,
    destination: &Path,
) -> Result<(usize, String), String> {
    let checksum_bytes = fetch_following_redirects(client, sha256_url, 4 * 1024).await?;
    let checksum_text = std::str::from_utf8(&checksum_bytes)
        .map_err(|err| format!("invalid UTF-8 checksum at `{sha256_url}`: {err}"))?;
    let expected_hex = parse_sha256_token(checksum_text)
        .ok_or_else(|| format!("malformed SHA-256 checksum document at `{sha256_url}`"))?;

    let mmdb_bytes = fetch_following_redirects(client, mmdb_url, MAX_MMDB_DOWNLOAD_BYTES).await?;
    let actual_hex = encode_lower_hex(&Sha256::digest(&mmdb_bytes));
    if !actual_hex.eq_ignore_ascii_case(&expected_hex) {
        return Err(format!(
            "SHA-256 mismatch for `{mmdb_url}`: expected {expected_hex}, got {actual_hex}"
        ));
    }

    let reader = Reader::from_source(mmdb_bytes.as_slice())
        .map_err(|err| format!("downloaded file from `{mmdb_url}` is not a valid MMDB: {err}"))?;
    if reader.metadata().node_count == 0 {
        return Err(format!(
            "downloaded MMDB from `{mmdb_url}` contains 0 nodes"
        ));
    }
    drop(reader);

    atomic_write_bytes(destination, "mmdb", &mmdb_bytes)?;
    Ok((mmdb_bytes.len(), actual_hex))
}

async fn fetch_following_redirects(
    client: &HttpsClient,
    initial_url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let parsed_start_uri =
        Uri::from_str(initial_url).map_err(|err| format!("invalid URL `{initial_url}`: {err}"))?;
    let allow_loopback = is_loopback_feed_uri(&parsed_start_uri);
    let mut current_url = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECT_HOPS {
        let uri = Uri::from_str(&current_url)
            .map_err(|err| format!("invalid URL `{current_url}`: {err}"))?;
        if !is_allowed_remote_feed_uri_with_loopback(&uri, allow_loopback) {
            return Err(format!(
                "blocked unsafe or non-HTTPS download URL `{current_url}`"
            ));
        }
        let request = Request::builder()
            .method("GET")
            .uri(uri.clone())
            .header(
                header::USER_AGENT,
                concat!("SilkGate/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::new()))
            .map_err(|err| err.to_string())?;

        let response = client
            .request(request)
            .await
            .map_err(|err| format!("HTTP request failed for `{current_url}`: {err}"))?;

        let status = response.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|val| val.to_str().ok())
                .ok_or_else(|| {
                    format!("redirect `{status}` from `{current_url}` missing Location")
                })?;
            current_url = resolve_redirect_url(&uri, location)?;
            continue;
        }

        if !status.is_success() {
            return Err(format!("HTTP {status} when downloading `{current_url}`"));
        }

        let collected = Limited::new(response.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|err| format!("failed reading response body from `{current_url}`: {err}"))?;
        return Ok(collected.to_bytes().to_vec());
    }
    Err(format!(
        "exceeded {MAX_REDIRECT_HOPS} HTTP redirects starting from `{initial_url}`"
    ))
}

fn parse_sha256_token(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?.trim();
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| token.to_ascii_lowercase())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
