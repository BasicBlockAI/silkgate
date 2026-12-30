//! Embedded `rust-embed` Web Admin UI asset serving (including pre-compressed `.gz` bundles),
//! RFC 9110 §12.5.3 `Accept-Encoding` negotiation, MIME resolution, and control-plane privacy headers.

use std::io::Read;

use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use rust_embed::RustEmbed;

use super::api::{AdminBody, admin_json, full_admin_body};

/// Hard ceiling (`2 MiB`) when decompressing embedded `.gz` UI assets for non-gzip HTTP clients.
const MAX_DECOMPRESSED_UI_ASSET_BYTES: u64 = 2 * 1024 * 1024;

#[derive(RustEmbed)]
#[folder = "../../web/admin/dist"]
struct AdminAssets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EncodingPreference {
    Gzip,
    Identity,
    NotAcceptable,
}

#[cfg(test)]
pub(super) fn serve_embedded_ui_asset(raw_path: &str) -> Response<AdminBody> {
    serve_embedded_ui_asset_for_headers(raw_path, &HeaderMap::new())
}

pub(super) fn serve_embedded_ui_asset_for_headers(
    raw_path: &str,
    headers: &HeaderMap,
) -> Response<AdminBody> {
    let trimmed = raw_path.trim_start_matches('/');
    let key = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if !std::path::Path::new(key)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
    {
        let mime = content_type_for_path(key);
        let cache = if key.starts_with("assets/") {
            "private, max-age=31536000, immutable"
        } else {
            "no-store"
        };

        if let Some(asset) = AdminAssets::get(key) {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CACHE_CONTROL, cache)
                .body(full_admin_body(Bytes::from(asset.data.into_owned())))
                .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())));
        }

        let gz_key = format!("{key}.gz");
        if let Some(gz_asset) = AdminAssets::get(&gz_key) {
            return match negotiate_asset_encoding(headers) {
                EncodingPreference::Gzip => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, mime)
                    .header(header::CONTENT_ENCODING, "gzip")
                    .header(header::VARY, "Accept-Encoding")
                    .header(header::CACHE_CONTROL, cache)
                    .body(full_admin_body(Bytes::from(gz_asset.data.into_owned())))
                    .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new()))),
                EncodingPreference::Identity => {
                    let mut plain = Vec::new();
                    let mut decoder = GzDecoder::new(gz_asset.data.as_ref())
                        .take(MAX_DECOMPRESSED_UI_ASSET_BYTES);
                    if decoder.read_to_end(&mut plain).is_ok() {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, mime)
                            .header(header::VARY, "Accept-Encoding")
                            .header(header::CACHE_CONTROL, cache)
                            .body(full_admin_body(Bytes::from(plain)))
                            .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())))
                    } else {
                        admin_json(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            r#"{"error":"admin_asset_decode_failed"}"#,
                        )
                    }
                }
                EncodingPreference::NotAcceptable => Response::builder()
                    .status(StatusCode::NOT_ACCEPTABLE)
                    .header(header::VARY, "Accept-Encoding")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_admin_body(Bytes::new()))
                    .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new()))),
            };
        }
    }

    if let Some(index) = AdminAssets::get("index.html") {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(full_admin_body(Bytes::from(index.data.into_owned())))
            .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())));
    }

    admin_json(StatusCode::NOT_FOUND, r#"{"error":"admin_ui_missing"}"#)
}

/// Evaluates all `Accept-Encoding` header lines per RFC 9110 §12.5.3 (handling `gzip` / `x-gzip`,
/// `identity`, `*`, `q=0` exclusions, and multiple header field lines).
pub(super) fn negotiate_asset_encoding(headers: &HeaderMap) -> EncodingPreference {
    let mut saw_any_header = false;
    let mut explicit_gzip: Option<bool> = None;
    let mut explicit_identity: Option<bool> = None;
    let mut wildcard: Option<bool> = None;

    for val in headers.get_all(header::ACCEPT_ENCODING) {
        saw_any_header = true;
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for member in raw.split(',') {
            let mut parts = member.split(';');
            let Some(coding) = parts.next().map(str::trim) else {
                continue;
            };
            if coding.is_empty() {
                continue;
            }
            let mut allowed = true;
            for param in parts {
                let trimmed = param.trim();
                if let Some(q_raw) = trimmed
                    .strip_prefix("q=")
                    .or_else(|| trimmed.strip_prefix("Q="))
                {
                    allowed = q_raw
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q.is_finite() && (0.0..=1.0).contains(&q) && q > 0.0);
                }
            }
            if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                explicit_gzip = Some(allowed);
            } else if coding.eq_ignore_ascii_case("identity") {
                explicit_identity = Some(allowed);
            } else if coding == "*" {
                wildcard = Some(allowed);
            }
        }
    }

    if !saw_any_header {
        return EncodingPreference::Identity;
    }
    if explicit_gzip.or(wildcard).unwrap_or(false) {
        EncodingPreference::Gzip
    } else if explicit_identity.or(wildcard).unwrap_or(true) {
        EncodingPreference::Identity
    } else {
        EncodingPreference::NotAcceptable
    }
}

pub(super) fn content_type_for_path(path: &str) -> &'static str {
    let extension = path.rsplit_once('.').map_or("", |(_, ext)| ext);
    match extension {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

const ADMIN_CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn stamp_admin_headers_on_map(headers: &mut HeaderMap) {
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(ADMIN_CSP_POLICY),
    );
}

pub(super) fn stamp_admin_privacy_headers(
    mut response: Response<AdminBody>,
) -> Response<AdminBody> {
    stamp_admin_headers_on_map(response.headers_mut());
    response
}
