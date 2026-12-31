//! Pure HTTP header, RFC 6265 cookie extraction, `Host` resolution, and open-redirect-safe
//! `return_to` helpers shared across gateway data-plane handlers.

use http::{HeaderMap, HeaderValue, Method, header};

use super::admin_mount::{header_str, unix_now_secs};
use super::trusted_ip::resolve_rfc7239_forwarded;
use crate::config::{MasterSecret, SilkGateConfig};
use crate::core::cookie::{ProtocolProfileHash, mint_tiered_pass_cookie, resolve_cookie_domain};
use silkgate_proto::GateLevel;

/// Parameters governing `Set-Cookie` emission for minted or silently renewed pass cookies.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PassCookieAttachContext<'a> {
    pub(crate) session_id: u64,
    pub(crate) assurance: GateLevel,
    pub(crate) proto_hash: ProtocolProfileHash,
    pub(crate) is_https: bool,
    pub(crate) request_host: Option<&'a str>,
}

pub(crate) fn attach_pass_cookie(
    headers: &mut HeaderMap,
    master: &MasterSecret,
    config: &SilkGateConfig,
    context: PassCookieAttachContext<'_>,
) {
    let token = mint_tiered_pass_cookie(
        master,
        unix_now_secs(),
        config.security.cookie_ttl_secs,
        context.session_id,
        context.proto_hash,
        context.assurance,
    );
    let domain_attr = resolve_cookie_domain(
        config.security.cookie_domain.as_deref(),
        context.request_host,
    )
    .map_or_else(String::new, |domain| format!("; Domain={domain}"));
    let secure_attr = if context.is_https { "; Secure" } else { "" };
    let header_text = format!(
        "{}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{domain_attr}{secure_attr}",
        config.security.cookie_name, config.security.cookie_ttl_secs
    );
    if let Ok(header_value) = HeaderValue::from_str(&header_text) {
        headers.append(header::SET_COOKIE, header_value);
    }
}

/// Resolves the client-requested `Host` / `:authority`, honoring `X-Forwarded-Host` and `RFC 7239`
/// `Forwarded: host=...` only across trusted proxies.
pub(crate) fn resolve_effective_request_host<'a>(
    headers: &'a HeaderMap,
    uri: &'a http::Uri,
    via_trusted_proxy: bool,
    config: &SilkGateConfig,
) -> Option<&'a str> {
    if via_trusted_proxy {
        if let Some(forwarded_host) = header_str(headers, "x-forwarded-host")
            && let Some(rightmost) = forwarded_host
                .rsplit(',')
                .map(str::trim)
                .find(|entry| !entry.is_empty())
        {
            return Some(rightmost);
        }
        if let Some(rfc7239_host) = resolve_rfc7239_forwarded(headers, config).host {
            return Some(rfc7239_host);
        }
    }
    if let Some(host_header) = header_str(headers, header::HOST.as_str()) {
        let trimmed = host_header.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    uri.authority().map(http::uri::Authority::as_str)
}

/// Maximum same-name cookie entries inspected per request to defend against RFC 6265 cookie-tossing
/// shadowing (`Cookie: __sg_pass=stale_domain; __sg_pass=fresh_host`) without CPU amplification.
pub const MAX_SAME_NAME_COOKIE_CANDIDATES: usize = 4;

fn unwrap_optional_rfc6265_dquote(raw_val: &str) -> &str {
    let trimmed = raw_val.trim();
    if let Some(inner) = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        && !inner.contains('"')
    {
        return inner;
    }
    trimmed
}

/// Iterates over all values of `cookie_name` across one or more `Cookie` headers without heap allocation.
pub fn extract_named_cookies<'a, 'b>(
    headers: &'a HeaderMap,
    cookie_name: &'b str,
) -> impl Iterator<Item = &'a str> + use<'a, 'b> {
    headers
        .get_all(header::COOKIE)
        .into_iter()
        .filter_map(|hv| hv.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(move |pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key.trim() == cookie_name).then(|| unwrap_optional_rfc6265_dquote(value))
        })
}

/// Extracts the first named cookie value from incoming `Cookie` header(s) without heap allocation.
#[must_use]
pub fn extract_named_cookie<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    extract_named_cookies(headers, cookie_name).next()
}

/// Returns `true` for top-level browser HTML page navigations (`GET`/`HEAD` expecting HTML).
#[must_use]
pub fn is_browser_html_navigation(method: &Method, headers: &HeaderMap) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    if header_str(headers, "upgrade").is_some() {
        return false;
    }
    if let Some(requested_with) = header_str(headers, "x-requested-with")
        && requested_with.eq_ignore_ascii_case("XMLHttpRequest")
    {
        return false;
    }
    if let Some(mode) = header_str(headers, "sec-fetch-mode") {
        return mode.eq_ignore_ascii_case("navigate");
    }
    header_str(headers, header::ACCEPT.as_str())
        .is_some_and(|accept_header| accept_header.contains("text/html"))
}

/// Prevents open-redirect attacks by permitting only single-slash relative origin paths free of control characters.
#[must_use]
pub fn sanitize_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/')
        && !trimmed.starts_with("//")
        && !trimmed.contains('\\')
        && !trimmed.chars().any(char::is_control)
    {
        trimmed.chars().take(1_024).collect()
    } else {
        String::from("/")
    }
}
