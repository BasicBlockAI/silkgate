//! IETF RFC / W3C wire-protocol handshake detectors, zero-discrepancy URI path canonicalizer,
//! and `PATH_INFO` / matrix-parameter-hardened static media extension exemptions.

use std::borrow::Cow;

/// Borrowed HTTP request attributes evaluated for RFC-mandated protocol and static-asset exemptions.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolExemptionRequest<'a> {
    /// HTTP request method (`"GET"`, `"HEAD"`, `"POST"`, `"OPTIONS"`, etc.).
    pub method: &'a str,
    /// Normalized URI path from the HTTP request line (`req.uri().path()`).
    pub path: &'a str,
    /// Optional raw URI query string without leading `?`.
    pub query: Option<&'a str>,
    /// Optional `Content-Type` request header.
    pub content_type: Option<&'a str>,
    /// Optional `Origin` request header (present on cross-origin browser fetches).
    pub origin: Option<&'a str>,
    /// Optional `Access-Control-Request-Method` header (present on W3C CORS preflights).
    pub access_control_request_method: Option<&'a str>,
}

/// Canonicalizes an incoming URI path for security-policy evaluation (`[[routes]]` & static exemptions)
/// without mutating the upstream-forwarded request URI.
///
/// Neutralizes `CWE-436` proxy-vs-origin path interpretation discrepancies across `Apache httpd`,
/// `Tomcat`, `Jetty`, `Spring Boot`, `PHP-FPM` / `WordPress`, `Express`, and `Nginx`:
/// 1. Fast-paths already-clean POSIX URI paths in `O(len)` with **zero heap allocation** (`Cow::Borrowed`).
/// 2. Decodes printable ASCII percent-escapes (`%20..=%7E`, up to 2 passes so `/%61pi` and `/%2561pi`
///    resolve to `/api`, while preserving `%00` / control bytes `< 0x20` intact to block null-truncation).
/// 3. Converts `\` to `/`, strips Servlet `;matrix=param` suffixes on every segment (`/api;v=1.js` -> `/api`,
///    `/public/..;/admin` -> `/admin`, `/app.js;jsessionid=1` -> `/app.js`), collapses `//` and `/./`,
///    and resolves `/../` lexical parent segments safely at root `/`.
#[must_use]
pub fn canonicalize_policy_path(raw_path: &str) -> Cow<'_, str> {
    if is_fast_canonical_path(raw_path) {
        return Cow::Borrowed(raw_path);
    }

    let mut decoded = decode_printable_ascii_percent(raw_path);
    for _ in 0..2 {
        if !decoded.contains('%') {
            break;
        }
        let next = decode_printable_ascii_percent(&decoded);
        if next == decoded {
            break;
        }
        decoded = Cow::Owned(next.into_owned());
    }

    let slash_normalized: Cow<'_, str> = if decoded.contains('\\') {
        Cow::Owned(decoded.replace('\\', "/"))
    } else {
        decoded
    };

    let preserve_trailing_slash =
        slash_normalized.len() > 1 && slash_normalized.ends_with('/') && !raw_path.ends_with(';');
    let mut segments: Vec<&str> = Vec::new();
    for raw_segment in slash_normalized.split('/') {
        let segment = raw_segment.split(';').next().unwrap_or("");
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            let _ = segments.pop();
        } else {
            segments.push(segment);
        }
    }

    if segments.is_empty() {
        return Cow::Borrowed("/");
    }

    let capacity = segments.iter().map(|s| s.len() + 1).sum::<usize>() + 1;
    let mut out = String::with_capacity(capacity);
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    if preserve_trailing_slash {
        out.push('/');
    }
    Cow::Owned(out)
}

fn is_fast_canonical_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| matches!(b, b'%' | b';' | b'\\') || b < 0x20 || b == 0x7F)
    {
        return false;
    }
    if path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
    {
        return false;
    }
    true
}

fn decode_printable_ascii_percent(input: &str) -> Cow<'_, str> {
    if !input.contains('%') {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h_val), Some(l_val)) = (hex_nibble(hi), hex_nibble(lo))
        {
            let decoded = (h_val << 4) | l_val;
            if (0x20..=0x7E).contains(&decoded) {
                out.push(decoded);
                idx += 3;
                continue;
            }
        }
        out.push(byte);
        idx += 1;
    }
    match String::from_utf8(out) {
        Ok(valid) => Cow::Owned(valid),
        Err(_) => Cow::Borrowed(input),
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Returns `true` strictly for IETF RFC, W3C, and Git wire-protocol handshakes that cannot execute
/// interactive HTML/WASM challenges and carry zero site-specific filename assumptions:
/// - W3C Fetch Standard CORS preflight (`OPTIONS` + `Origin` + `Access-Control-Request-Method`)
/// - IETF RFC 8555 ACME `HTTP-01` certificate validation (`GET/HEAD /.well-known/acme-challenge/<token>`)
/// - IETF RFC 9309 Robot Exclusion Protocol (`GET/HEAD /robots.txt`)
/// - IETF RFC 9116 Security Contact Registry (`GET/HEAD /.well-known/security.txt`)
/// - Git Smart HTTP wire protocol (`service=git-upload-pack` / `application/x-git-upload-pack-request`)
#[must_use]
pub fn is_rfc_protocol_handshake(request: ProtocolExemptionRequest<'_>) -> bool {
    if is_w3c_cors_preflight(
        request.method,
        request.origin,
        request.access_control_request_method,
    ) {
        return true;
    }

    let is_read =
        request.method.eq_ignore_ascii_case("GET") || request.method.eq_ignore_ascii_case("HEAD");

    if is_read
        && (is_ietf_well_known_protocol_path(request.path)
            || is_rfc8555_acme_http01_path(request.path))
    {
        return true;
    }

    is_git_smart_http(
        request.method,
        request.path,
        request.query,
        request.content_type,
    )
}

fn is_w3c_cors_preflight(
    method: &str,
    origin: Option<&str>,
    access_control_request_method: Option<&str>,
) -> bool {
    if !method.eq_ignore_ascii_case("OPTIONS") {
        return false;
    }
    let has_origin = origin.is_some_and(|value| !value.trim().is_empty());
    let has_requested_method = access_control_request_method.is_some_and(|value| {
        let trimmed = value.trim();
        !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_alphabetic())
    });
    has_origin && has_requested_method
}

fn is_rfc8555_acme_http01_path(path: &str) -> bool {
    let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") else {
        return false;
    };
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn is_ietf_well_known_protocol_path(path: &str) -> bool {
    matches!(path, "/robots.txt" | "/.well-known/security.txt")
}

/// Returns `true` when `path` resolves to a genuine W3C/IANA static subresource media extension
/// (stylesheets, scripts, WASM, Web App Manifest `.webmanifest`, images, or web fonts).
///
/// Rejects:
/// - Control / null-byte percent-encoding tricks (`/wp-login.php%00.png`);
/// - Servlet matrix-parameter spoofing (`/search;v=1.js` canonicalizes to `/search`);
/// - `Apache httpd` / `PHP-FPM` / `CGI` / `JSP` `PATH_INFO` spoofing (`/wp-login.php/logo.png`,
///   `/index.php/wp-json/x.css`, `/cgi-bin/script/a.js`);
/// - `Apache mod_mime` multi-extension script execution (`/uploads/shell.php.png`).
#[must_use]
pub fn has_exempt_static_extension(path: &str) -> bool {
    if has_control_or_encoded_control_byte(path) {
        return false;
    }

    let canonical = canonicalize_policy_path(path);
    if canonical.ends_with('/') {
        return false;
    }

    let trimmed = canonical.trim_start_matches('/');
    if trimmed.is_empty() {
        return false;
    }

    let mut segments = trimmed.split('/').peekable();
    let mut final_segment = "";
    while let Some(seg) = segments.next() {
        if segments.peek().is_some() {
            // Ancestor directory segment: reject `cgi-bin` or executable script `PATH_INFO` parents!
            if seg.eq_ignore_ascii_case("cgi-bin") || segment_contains_dynamic_script_ext(seg) {
                return false;
            }
        } else {
            final_segment = seg;
        }
    }

    if final_segment.is_empty() || segment_contains_dynamic_script_ext(final_segment) {
        return false;
    }

    let Some((_, extension)) = final_segment.rsplit_once('.') else {
        return false;
    };
    is_static_media_ext(extension)
}

fn has_control_or_encoded_control_byte(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut idx = 0_usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte < 0x20 || byte == 0x7F {
            return true;
        }
        if byte == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h_val), Some(l_val)) = (hex_nibble(hi), hex_nibble(lo))
        {
            let decoded = (h_val << 4) | l_val;
            if decoded < 0x20 || decoded == 0x7F {
                return true;
            }
        }
        idx += 1;
    }
    false
}

/// Returns `true` when an exact route target (`"/wp-login.php"`, `"/cgi-bin/admin.cgi"`,
/// `"/cgi-bin/portal"`) names an executable CGI/PHP/JSP/ASP script that accepts trailing `PATH_INFO`.
#[must_use]
pub(crate) fn path_targets_dynamic_script(clean_path: &str) -> bool {
    let trimmed = clean_path.trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let mut saw_cgi_bin_parent = false;
    let mut final_seg = "";
    let mut iter = trimmed.split('/').peekable();
    while let Some(seg) = iter.next() {
        if iter.peek().is_some() {
            if seg.eq_ignore_ascii_case("cgi-bin") {
                saw_cgi_bin_parent = true;
            }
        } else {
            final_seg = seg;
        }
    }
    (saw_cgi_bin_parent && !final_seg.is_empty()) || segment_contains_dynamic_script_ext(final_seg)
}

fn segment_contains_dynamic_script_ext(segment: &str) -> bool {
    // Skip the leading stem before the first `.` (`php.js` is a valid JS Prism grammar file, whereas
    // `wp-login.php` or `shell.php.png` has `.php` as an extension part after the stem!).
    let Some((_, ext_chain)) = segment.split_once('.') else {
        return false;
    };
    ext_chain.split('.').any(|part| {
        matches!(
            part.to_ascii_lowercase().as_str(),
            "php"
                | "phtml"
                | "php3"
                | "php4"
                | "php5"
                | "php7"
                | "php8"
                | "phar"
                | "jsp"
                | "jspx"
                | "jsw"
                | "jsv"
                | "jspf"
                | "do"
                | "action"
                | "asp"
                | "aspx"
                | "ashx"
                | "asmx"
                | "axd"
                | "cgi"
                | "fcgi"
                | "pl"
                | "cfm"
                | "cfml"
        )
    })
}

fn is_static_media_ext(extension: &str) -> bool {
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "css"
            | "js"
            | "mjs"
            | "wasm"
            | "webmanifest"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "avif"
            | "svg"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
    )
}

/// Returns `true` when an upstream `2xx` response carries a dynamic document, JSON/XML API, or
/// `SSE` `Content-Type` incompatible with an unverified catch-all static media exemption.
///
/// Neutralizes Web Cache Deception and framework suffix-routing bypasses (such as `GET /wiki/Node.js`
/// returning `text/html` or `GET /orders/123.css` returning `application/json`), while leaving `4xx`/`5xx`/`3xx`
/// status responses and legitimate `application/manifest+json` or `image/svg+xml` subresources untouched.
#[must_use]
pub fn is_dynamic_mime_for_static_asset(is_2xx_success: bool, content_type: Option<&str>) -> bool {
    if !is_2xx_success {
        return false;
    }
    let Some(raw_header) = content_type else {
        return false;
    };
    let essence = raw_header.split(';').next().unwrap_or("").trim();
    if essence.is_empty() || essence.eq_ignore_ascii_case("application/manifest+json") {
        return false;
    }
    essence.eq_ignore_ascii_case("text/html")
        || essence.eq_ignore_ascii_case("application/xhtml+xml")
        || essence.eq_ignore_ascii_case("application/json")
        || essence.eq_ignore_ascii_case("text/event-stream")
        || essence.eq_ignore_ascii_case("application/xml")
        || essence.eq_ignore_ascii_case("text/xml")
        || essence.eq_ignore_ascii_case("application/rss+xml")
        || essence.eq_ignore_ascii_case("application/atom+xml")
        || essence
            .get(essence.len().saturating_sub(5)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case("+json"))
}

fn has_dynamic_script_ancestor_segment(canonical_path: &str) -> bool {
    let trimmed = canonical_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let mut segments = trimmed.split('/').peekable();
    while let Some(seg) = segments.next() {
        if segments.peek().is_some()
            && (seg.eq_ignore_ascii_case("cgi-bin") || segment_contains_dynamic_script_ext(seg))
        {
            return true;
        }
    }
    false
}

fn is_git_smart_http(
    method: &str,
    path: &str,
    query: Option<&str>,
    content_type: Option<&str>,
) -> bool {
    if has_control_or_encoded_control_byte(path) {
        return false;
    }
    let canonical = canonicalize_policy_path(path);
    if has_dynamic_script_ancestor_segment(&canonical) {
        return false;
    }

    let is_read = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
    if is_read
        && canonical.ends_with("/info/refs")
        && let Some(raw_query) = query
    {
        return raw_query
            .split('&')
            .any(|pair| pair == "service=git-upload-pack" || pair == "service=git-receive-pack");
    }

    if method.eq_ignore_ascii_case("POST")
        && (canonical.ends_with("/git-upload-pack") || canonical.ends_with("/git-receive-pack"))
        && let Some(raw_content_type) = content_type
    {
        let lower_content_type = raw_content_type.to_ascii_lowercase();
        return lower_content_type.starts_with("application/x-git-upload-pack-request")
            || lower_content_type.starts_with("application/x-git-receive-pack-request");
    }

    false
}
