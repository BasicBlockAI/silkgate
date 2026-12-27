//! HTTPS `ETag/304` remote CIDR feed fetcher, SSRF redirect validator, and atomic JSON disk cache.

use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use serde::{Deserialize, Serialize};

use super::bot_feeds::{CachedFeedEntry, FeedSpec};
use super::http_fetch::{HttpsClient, atomic_write_bytes, resolve_redirect_url};
use crate::config::validate::{is_allowed_remote_feed_uri_with_loopback, is_loopback_feed_uri};
use crate::core::bot_feeds::{is_safe_remote_public_prefix, parse_and_validate_cidr_feed};

/// Maximum HTTP response payload accepted per remote CIDR feed (`2 MiB`).
const MAX_FEED_DOWNLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Maximum HTTP `30x` redirect hops followed when fetching a remote CIDR feed.
const MAX_FEED_REDIRECT_HOPS: usize = 5;

/// Per-request timeout applied to remote CIDR feed downloads (`15 seconds`).
const FEED_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiskCacheDoc {
    #[serde(default)]
    entries: Vec<CachedFeedEntry>,
}

pub(super) async fn fetch_single_feed(
    client: &HttpsClient,
    spec: &FeedSpec,
    previous: Option<&CachedFeedEntry>,
    now_unix: u64,
) -> Result<CachedFeedEntry, String> {
    tokio::time::timeout(
        FEED_HTTP_TIMEOUT,
        fetch_single_feed_within_deadline(client, spec, previous, now_unix),
    )
    .await
    .map_err(|_| format!("timeout fetching `{}`", spec.url))?
}

async fn fetch_single_feed_within_deadline(
    client: &HttpsClient,
    spec: &FeedSpec,
    previous: Option<&CachedFeedEntry>,
    now_unix: u64,
) -> Result<CachedFeedEntry, String> {
    let initial_uri = Uri::from_str(&spec.url)
        .map_err(|err| format!("invalid feed URL `{}`: {err}", spec.url))?;
    let allow_loopback = is_loopback_feed_uri(&initial_uri);
    let mut current_url = spec.url.clone();
    for _ in 0..=MAX_FEED_REDIRECT_HOPS {
        let uri = Uri::from_str(&current_url)
            .map_err(|err| format!("invalid feed URL `{current_url}`: {err}"))?;
        if !is_allowed_remote_feed_uri_with_loopback(&uri, allow_loopback) {
            return Err(format!(
                "blocked unsafe or non-HTTPS feed redirect `{current_url}`"
            ));
        }

        let mut builder = Request::builder()
            .method("GET")
            .uri(uri.clone())
            .header(
                header::USER_AGENT,
                concat!("SilkGate/", env!("CARGO_PKG_VERSION")),
            )
            .header(
                header::ACCEPT,
                "application/json, text/plain;q=0.9, */*;q=0.1",
            );

        if current_url == spec.url
            && let Some(prev) = previous
        {
            if let Some(etag) = &prev.etag {
                builder = builder.header(header::IF_NONE_MATCH, etag.as_str());
            }
            if let Some(last_mod) = &prev.last_modified {
                builder = builder.header(header::IF_MODIFIED_SINCE, last_mod.as_str());
            }
        }

        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|err| err.to_string())?;
        let response = tokio::time::timeout(FEED_HTTP_TIMEOUT, client.request(request))
            .await
            .map_err(|_| format!("timeout fetching `{current_url}`"))?
            .map_err(|err| {
                if has_non_public_dns_block_cause(&err) {
                    format!("blocked non-public DNS target for `{current_url}`")
                } else {
                    format!("HTTPS transport error fetching `{current_url}`")
                }
            })?;

        let status = response.status();
        if status == StatusCode::NOT_MODIFIED
            && let Some(prev) = previous
        {
            let mut refreshed = prev.clone();
            refreshed.name.clone_from(&spec.name);
            refreshed.target = spec.target;
            refreshed.updated_unix = now_unix;
            return Ok(refreshed);
        }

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
                .ok_or_else(|| format!("redirect `{status}` missing Location"))?;
            current_url = resolve_redirect_url(&uri, location)?;
            continue;
        }

        if !status.is_success() {
            return Err(format!("HTTP {status} from `{current_url}`"));
        }

        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|val| val.to_str().ok())
            .map(str::to_owned);
        let last_modified = response
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|val| val.to_str().ok())
            .map(str::to_owned);

        let body_bytes = Limited::new(response.into_body(), MAX_FEED_DOWNLOAD_BYTES)
            .collect()
            .await
            .map_err(|err| format!("failed reading feed body from `{current_url}`: {err}"))?
            .to_bytes();

        let prefixes = parse_and_validate_cidr_feed(&body_bytes).map_err(|err| err.to_string())?;
        return Ok(CachedFeedEntry {
            name: spec.name.clone(),
            url: spec.url.clone(),
            target: spec.target,
            prefixes,
            etag,
            last_modified,
            updated_unix: now_unix,
        });
    }
    Err(format!(
        "exceeded {MAX_FEED_REDIRECT_HOPS} redirects from `{}`",
        spec.url
    ))
}

pub(super) fn load_validated_disk_cache(path: &Path) -> Vec<CachedFeedEntry> {
    let Ok(raw_text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<DiskCacheDoc>(&raw_text) else {
        return Vec::new();
    };
    doc.entries
        .into_iter()
        .filter_map(|mut entry| {
            entry.prefixes.retain(is_safe_remote_public_prefix);
            (!entry.prefixes.is_empty()).then_some(entry)
        })
        .collect()
}

pub(super) fn persist_disk_cache(path: &Path, entries: &[CachedFeedEntry]) {
    if path.as_os_str().is_empty() || (entries.is_empty() && !path.exists()) {
        return;
    }
    let Ok(serialized) = serde_json::to_string_pretty(&DiskCacheDoc {
        entries: entries.to_vec(),
    }) else {
        return;
    };
    let _ = atomic_write_bytes(path, "json", serialized.as_bytes());
}

fn has_non_public_dns_block_cause(err: &dyn std::error::Error) -> bool {
    let mut cursor: Option<&dyn std::error::Error> = Some(err);
    while let Some(current) = cursor {
        if current.to_string().contains("non-public IP") {
            return true;
        }
        cursor = current.source();
    }
    false
}
