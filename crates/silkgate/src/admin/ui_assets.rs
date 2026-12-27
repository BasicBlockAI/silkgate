//! Embedded `rust-embed` Web Admin UI asset serving, MIME resolution, and control-plane privacy headers.

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use rust_embed::RustEmbed;

use super::api::{AdminBody, admin_json, full_admin_body};

#[derive(RustEmbed)]
#[folder = "../../web/admin/dist"]
struct AdminAssets;

pub(super) fn serve_embedded_ui_asset(raw_path: &str) -> Response<AdminBody> {
    let trimmed = raw_path.trim_start_matches('/');
    let key = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if let Some(asset) = AdminAssets::get(key) {
        let mime = content_type_for_path(key);
        let cache = if key.starts_with("assets/") {
            "private, max-age=31536000, immutable"
        } else {
            "no-store"
        };
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime)
            .header(header::CACHE_CONTROL, cache)
            .body(full_admin_body(Bytes::from(asset.data.into_owned())))
            .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())));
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
