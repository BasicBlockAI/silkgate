//! Streaming bounded-window (`<= 16 KiB`) HTML `<head>` auto-injector for `/__silkgate/sdk.js`.
//!
//! Operates strictly on `200 OK` uncompressed UTF-8/ASCII `text/html` top-level browser navigations
//! when `security.auto_inject_sdk = true` and dynamic API signing is active for the site. Splices
//! `<script [nonce="..."] src="/__silkgate/sdk.js"></script>` once inside `<head>` and streams all
//! subsequent chunks zero-copy without buffering the full document.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};

use super::cors_sig::{
    augment_upstream_cors_response, resolve_authorized_sibling_cors_origin,
    strip_sig_from_preflight_request,
};
use super::handlers::{header_str, is_browser_html_navigation};
use super::reverse_proxy::ProxyBody;
use crate::config::SilkGateConfig;
use crate::core::bots::has_exempt_static_extension;
use crate::core::sdk_html_scan::{
    HtmlSdkScanDecision, MAX_HTML_INJECT_SCAN_BYTES, build_csp_compatible_sdk_script_tag,
    scan_html_head_for_sdk_injection,
};

/// Pre-origin request preparation state for sibling CORS preflights and HTML `<head>` `sdk.js` auto-injection.
pub(crate) struct OutboundSdkCorsPlan {
    sibling_cors_origin: Option<String>,
    is_sibling_cors_preflight: bool,
    should_inject_sdk: bool,
}

impl OutboundSdkCorsPlan {
    /// Propagates `X-Request-Id`, strips `x-silkgate-sig` from sibling CORS preflights, and prepares HTML auto-injection.
    pub(crate) fn prepare(
        config: &SilkGateConfig,
        request: &mut Request<Incoming>,
        normalized_host: Option<&str>,
        request_path: &str,
        is_https: bool,
        request_id: &str,
    ) -> Self {
        if config.logging.propagate_request_id
            && !request_id.is_empty()
            && let Ok(request_id_header) = HeaderValue::from_str(request_id)
        {
            request
                .headers_mut()
                .insert("x-request-id", request_id_header);
        }
        let sibling_cors_origin = resolve_authorized_sibling_cors_origin(
            config,
            request.headers(),
            normalized_host,
            is_https,
        )
        .map(str::to_owned);
        let is_sibling_cors_preflight = request.method() == Method::OPTIONS
            && sibling_cors_origin.is_some()
            && request
                .headers()
                .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
        if is_sibling_cors_preflight {
            let _ = strip_sig_from_preflight_request(request.headers_mut());
        }
        let req_method = request.method().clone();
        let should_inject_sdk = prepare_sdk_injection_request(
            config,
            normalized_host,
            &req_method,
            request_path,
            request.headers_mut(),
        );
        Self {
            sibling_cors_origin,
            is_sibling_cors_preflight,
            should_inject_sdk,
        }
    }

    /// Augments approved sibling CORS response headers and wraps `200 OK` HTML responses for `<head>` `sdk.js` injection.
    #[must_use]
    pub(crate) fn apply_to_response(
        self,
        mut response: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        if let Some(origin) = self.sibling_cors_origin.as_deref() {
            augment_upstream_cors_response(
                response.headers_mut(),
                origin,
                self.is_sibling_cors_preflight,
            );
        }
        if self.should_inject_sdk {
            if response.status() == StatusCode::NOT_MODIFIED {
                tag_injected_response_etag(response.headers_mut());
            } else {
                response = maybe_inject_sdk_into_html_response(response);
            }
        }
        response
    }
}

/// Prepares an eligible outbound HTML navigation request for `sdk.js` auto-injection by removing
/// `Accept-Encoding` (so the upstream origin sends plain HTML for the `<head>` prefix scan) and
/// translating transform-tagged `If-None-Match` validators so turning `auto_inject_sdk` on or off
/// immediately invalidates pre-transition cached HTML while preserving steady-state `304` revalidation.
///
/// Leaves all static assets (`.js`, `.css`, images), API `fetch/XHR`, `SSE`, and `WebSocket`
/// requests 100% untouched with full native upstream compression.
pub(crate) fn prepare_sdk_injection_request(
    config: &SilkGateConfig,
    normalized_host: Option<&str>,
    method: &Method,
    request_path: &str,
    request_headers: &mut HeaderMap,
) -> bool {
    if method != Method::GET
        || !config.should_auto_inject_sdk_for_host(normalized_host)
        || has_exempt_static_extension(request_path)
        || !is_browser_html_navigation(method, request_headers)
    {
        return false;
    }
    request_headers.remove(header::ACCEPT_ENCODING);
    rewrite_conditional_validators_for_injection(request_headers);
    true
}

/// Wraps a `200 OK` uncompressed `text/html` upstream response in [`SdkInjectingBody`], updating
/// RFC 9110 framing/validator headers (`Content-Length`, `Accept-Ranges`, weak `ETag`) and honoring
/// any `Content-Security-Policy` script `'nonce-...'` token.
#[must_use]
pub(crate) fn maybe_inject_sdk_into_html_response(
    response: Response<ProxyBody>,
) -> Response<ProxyBody> {
    if !is_injectable_html_response(&response) {
        return response;
    }
    let csp_headers: Vec<&str> = response
        .headers()
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|header_value| header_value.to_str().ok())
        .collect();
    let Some(script_tag) = build_csp_compatible_sdk_script_tag(&csp_headers) else {
        return response;
    };

    let (mut parts, inner_body) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::ACCEPT_RANGES);
    tag_injected_response_etag(&mut parts.headers);

    let wrapped = SdkInjectingBody::new(inner_body, script_tag.into_bytes()).boxed();
    Response::from_parts(parts, wrapped)
}

fn is_injectable_html_response(response: &Response<ProxyBody>) -> bool {
    if response.status() != StatusCode::OK {
        return false;
    }
    if let Some(encoding) = header_str(response.headers(), header::CONTENT_ENCODING.as_str()) {
        let trimmed = encoding.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
            return false;
        }
    }
    if let Some(disposition) = header_str(response.headers(), header::CONTENT_DISPOSITION.as_str())
        && disposition
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("attachment")
    {
        return false;
    }
    let Some(content_type) = header_str(response.headers(), header::CONTENT_TYPE.as_str()) else {
        return false;
    };
    is_ascii_compatible_text_html(content_type)
}

fn is_ascii_compatible_text_html(raw_content_type: &str) -> bool {
    let mut parts = raw_content_type.split(';');
    let Some(essence) = parts.next().map(str::trim) else {
        return false;
    };
    if !essence.eq_ignore_ascii_case("text/html") {
        return false;
    }
    for param in parts {
        let Some((key, val)) = param.trim().split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("charset") {
            let charset = val.trim().trim_matches('"').trim_matches('\'');
            if charset.eq_ignore_ascii_case("utf-16")
                || charset.eq_ignore_ascii_case("utf-16le")
                || charset.eq_ignore_ascii_case("utf-16be")
                || charset.eq_ignore_ascii_case("utf-32")
            {
                return false;
            }
        }
    }
    true
}

fn rewrite_conditional_validators_for_injection(request_headers: &mut HeaderMap) {
    let Some(raw_inm) = header_str(request_headers, header::IF_NONE_MATCH.as_str()) else {
        request_headers.remove(header::IF_MODIFIED_SINCE);
        return;
    };
    let mut restored_tokens = Vec::new();
    for raw_tok in raw_inm.split(',') {
        let tok = raw_tok.trim();
        if let Some(inner) = tok
            .strip_prefix("W/\"")
            .or_else(|| tok.strip_prefix("w/\""))
        {
            if let Some(orig) = inner.strip_suffix("-sg\"") {
                restored_tokens.push(format!("\"{orig}\""));
            } else if let Some(orig) = inner.strip_suffix("-sgw\"") {
                restored_tokens.push(format!("W/\"{orig}\""));
            }
        }
    }
    if restored_tokens.is_empty() {
        request_headers.remove(header::IF_NONE_MATCH);
        request_headers.remove(header::IF_MODIFIED_SINCE);
    } else if let Ok(header_value) = HeaderValue::from_str(&restored_tokens.join(", ")) {
        request_headers.insert(header::IF_NONE_MATCH, header_value);
    }
}

fn tag_injected_response_etag(headers: &mut HeaderMap) {
    let Some(existing) = header_str(headers, header::ETAG.as_str()).map(str::trim) else {
        return;
    };
    let transformed = if let Some(weak_inner) = existing
        .strip_prefix("W/\"")
        .or_else(|| existing.strip_prefix("w/\""))
        .and_then(|s| s.strip_suffix('"'))
    {
        if weak_inner.ends_with("-sg") || weak_inner.ends_with("-sgw") {
            return;
        }
        format!("W/\"{weak_inner}-sgw\"")
    } else if let Some(strong_inner) = existing.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
    {
        format!("W/\"{strong_inner}-sg\"")
    } else {
        return;
    };
    if let Ok(weak_etag_header) = HeaderValue::from_str(&transformed) {
        headers.insert(header::ETAG, weak_etag_header);
    }
}

enum InjectStreamPhase {
    Scanning { buf: Vec<u8>, script_tag: Vec<u8> },
    Passthrough { queued_frame: Option<Frame<Bytes>> },
    Done,
}

struct SdkInjectingBody {
    inner: ProxyBody,
    phase: InjectStreamPhase,
}

impl SdkInjectingBody {
    fn new(inner: ProxyBody, script_tag: Vec<u8>) -> Self {
        Self {
            inner,
            phase: InjectStreamPhase::Scanning {
                buf: Vec::with_capacity(4 * 1024),
                script_tag,
            },
        }
    }
}

impl Body for SdkInjectingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        loop {
            match &mut this.phase {
                InjectStreamPhase::Done => return Poll::Ready(None),
                InjectStreamPhase::Passthrough { queued_frame } => {
                    if let Some(frame) = queued_frame.take() {
                        return Poll::Ready(Some(Ok(frame)));
                    }
                    return Pin::new(&mut this.inner).poll_frame(cx);
                }
                InjectStreamPhase::Scanning { buf, script_tag } => {
                    match Pin::new(&mut this.inner).poll_frame(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Err(err))) => {
                            this.phase = InjectStreamPhase::Done;
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                            Ok(chunk) => {
                                let remaining_window =
                                    MAX_HTML_INJECT_SCAN_BYTES.saturating_sub(buf.len());
                                let take_len = chunk.len().min(remaining_window);
                                if take_len > 0 {
                                    buf.extend_from_slice(&chunk.slice(..take_len));
                                }
                                let tail_chunk = chunk.slice(take_len..);
                                let queued_frame =
                                    (!tail_chunk.is_empty()).then(|| Frame::data(tail_chunk));
                                let decision = scan_html_head_for_sdk_injection(buf, false);
                                match decision {
                                    HtmlSdkScanDecision::NeedMoreBytes
                                        if buf.len() < MAX_HTML_INJECT_SCAN_BYTES
                                            && queued_frame.is_none() => {}
                                    HtmlSdkScanDecision::InjectAt(offset) => {
                                        let out = splice_script_tag(buf, script_tag, offset);
                                        this.phase =
                                            InjectStreamPhase::Passthrough { queued_frame };
                                        return Poll::Ready(Some(Ok(Frame::data(out))));
                                    }
                                    HtmlSdkScanDecision::NeedMoreBytes
                                    | HtmlSdkScanDecision::SkipUnchanged => {
                                        let untouched = Bytes::from(std::mem::take(buf));
                                        this.phase =
                                            InjectStreamPhase::Passthrough { queued_frame };
                                        if !untouched.is_empty() {
                                            return Poll::Ready(Some(Ok(Frame::data(untouched))));
                                        }
                                    }
                                }
                            }
                            Err(non_data_frame) => {
                                let flushed = finalize_scan_buffer(buf, script_tag);
                                if let Some(data_bytes) = flushed {
                                    this.phase = InjectStreamPhase::Passthrough {
                                        queued_frame: Some(non_data_frame),
                                    };
                                    return Poll::Ready(Some(Ok(Frame::data(data_bytes))));
                                }
                                this.phase = InjectStreamPhase::Passthrough { queued_frame: None };
                                return Poll::Ready(Some(Ok(non_data_frame)));
                            }
                        },
                        Poll::Ready(None) => {
                            let flushed = finalize_scan_buffer(buf, script_tag);
                            this.phase = InjectStreamPhase::Done;
                            return Poll::Ready(flushed.map(|bytes| Ok(Frame::data(bytes))));
                        }
                    }
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.phase {
            InjectStreamPhase::Passthrough { queued_frame: None } => self.inner.size_hint(),
            InjectStreamPhase::Scanning { .. }
            | InjectStreamPhase::Passthrough {
                queued_frame: Some(_),
            } => SizeHint::default(),
            InjectStreamPhase::Done => SizeHint::with_exact(0),
        }
    }
}

fn finalize_scan_buffer(buf: &mut Vec<u8>, script_tag: &[u8]) -> Option<Bytes> {
    if buf.is_empty() {
        return None;
    }
    match scan_html_head_for_sdk_injection(buf, true) {
        HtmlSdkScanDecision::InjectAt(offset) => Some(splice_script_tag(buf, script_tag, offset)),
        HtmlSdkScanDecision::NeedMoreBytes | HtmlSdkScanDecision::SkipUnchanged => {
            Some(Bytes::from(std::mem::take(buf)))
        }
    }
}

fn splice_script_tag(buf: &[u8], script_tag: &[u8], offset: usize) -> Bytes {
    let clamped = offset.min(buf.len());
    let head_part = buf.get(..clamped).unwrap_or(&[]);
    let tail_part = buf.get(clamped..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(buf.len().saturating_add(script_tag.len()));
    out.extend_from_slice(head_part);
    out.extend_from_slice(script_tag);
    out.extend_from_slice(tail_part);
    Bytes::from(out)
}
