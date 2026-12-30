//! Core HTTP request pipeline, shared data-plane runtime, cookie attachment, and origin dispatch.

use std::sync::Arc;
use std::time::Instant;

use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;

pub(crate) use super::admin_mount::{
    api_verification_required_response, dynamic_sig_required_response,
    dynamic_sig_subrequest_response, header_str, json_response, session_rate_limited_response,
    unix_now_ms, unix_now_secs,
};
use super::admin_mount::{dispatch_same_port_admin, match_same_port_admin};
use super::bot_feeds::BotFeedManager;
use super::event_log::{EventLogSink, new_shared_event_log_sink};
use super::fcrdns::FcrDnsVerifier;
use super::fingerprint::{NativeTlsProfile, extract_protocol_fingerprint};
use super::forward_auth::{
    ChallengeRenderContext, forbidden_response, handle_internal_endpoint,
    render_challenge_html_response,
};
use super::gate_eval::{
    ForwardDecision, GateDecision, GateEvalInput, UnverifiedStaticMimeGuard, evaluate_gate_policy,
    evaluate_unverified_static_mime_leak,
};
use super::geoip::GeoIpResolver;
use super::reverse_proxy::{ProxyBody, UpstreamClient};
use super::rfc9110::has_smuggling_framing_anomaly;
use super::sni_tls::ListenerTlsReloadHandle;
use super::trusted_ip::{
    PeerTransport, ResolvedClient, TlsFingerprintSource, resolve_client_identity,
    resolve_rfc7239_forwarded,
};
use crate::admin::credentials::AdminCredentialManager;
use crate::admin::telemetry_store::TelemetrySnapshotStore;
use crate::config::{ConfigStore, EventLogMode, MasterSecret, SilkGateConfig};
use crate::core::api_shield::{DynamicApiShield, SessionRouteRateLimiter};
use crate::core::bots::is_dynamic_mime_for_static_asset;
use crate::core::challenge::{ChallengeEngine, SubnetRateLimiter};
use crate::core::cookie::{
    CanonicalSubnet, ProtocolProfileHash, VerifiedCookieCache, mint_tiered_pass_cookie,
    resolve_cookie_domain,
};
use crate::core::metrics::{GatewayMetrics, InterceptEvent};
use silkgate_proto::GateLevel;

/// Shared data-plane runtime state cloned cheaply (`Arc`) across all listener tasks.
#[derive(Debug, Clone)]
pub struct ProxyRuntime {
    /// Wait-free `ArcSwap<SilkGateConfig>` configuration store.
    pub config: Arc<ConfigStore>,
    /// 32-byte symmetric root secret shared behind `Arc` (zero bitwise key copies on clone).
    pub master_secret: Arc<MasterSecret>,
    /// Bounded sharded-concurrent cache of already-authenticated pass cookies (`~100 ns` repeat hits).
    pub cookie_cache: Arc<VerifiedCookieCache>,
    /// Stateless challenge token issuer, nonce replay filter, and physics verifier.
    pub challenge_engine: Arc<ChallengeEngine>,
    /// Per-subnet rate limiter for social `OpenGraph` preview crawlers.
    pub social_limiter: Arc<SubnetRateLimiter>,
    /// Bounded NAT-safe per-session (`(session_id, route_index)`) rate limiter.
    pub session_limiter: Arc<SessionRouteRateLimiter>,
    /// Bounded per-tab `2,048`-packet `ReplayWindow` and `X-Silkgate-Sig` dynamic API signature verifier.
    pub api_shield: Arc<DynamicApiShield>,
    /// Async bounded-cache `FCrDNS` search-engine verifier.
    pub fcrdns: Arc<FcrDnsVerifier>,
    /// Lock-free `O(log N)` remote & built-in crawler CIDR feed manager.
    pub bot_feeds: Arc<BotFeedManager>,
    /// Lock-free offline `.mmdb` ASN & Country lookup resolver.
    pub geoip: Arc<GeoIpResolver>,
    /// Lock-free atomic traffic & crawler metrics + 200-entry intercept ring buffer.
    pub metrics: Arc<GatewayMetrics>,
    /// Hashed `sgadmin` credentials & random secret sub-path manager for same-port Admin UI mounting.
    pub admin_creds: Arc<AdminCredentialManager>,
    /// Cold-path bounded `0600` telemetry snapshot manager (`telemetry.json`).
    pub telemetry_store: Arc<TelemetrySnapshotStore>,
    /// Live listener TLS reload handle enabling `0ms` Web Admin SNI certificate hot-swaps.
    pub tls_listener: ListenerTlsReloadHandle,
    /// Non-blocking micro-batched `JSONL` security and verification event stream (`0` threads when `"off"`).
    pub event_log: Arc<EventLogSink>,
    /// Streaming `Hyper 1.x` HTTP/HTTPS/Unix upstream reverse-proxy client.
    pub upstream: UpstreamClient,
}

impl ProxyRuntime {
    /// Constructs a complete data-plane runtime around `config` and `master_secret`.
    #[must_use]
    pub fn new(
        config: Arc<ConfigStore>,
        master_secret: MasterSecret,
        fcrdns: Arc<FcrDnsVerifier>,
        metrics: Arc<GatewayMetrics>,
    ) -> Self {
        let initial_snapshot = config.load();
        let initial_geoip = GeoIpResolver::from_config(&initial_snapshot.geoip);
        let initial_bot_feeds = BotFeedManager::from_config(&initial_snapshot.bots);
        drop(initial_snapshot);
        let admin_creds = AdminCredentialManager::unconfigured_placeholder();
        Self {
            config,
            master_secret: Arc::new(master_secret),
            cookie_cache: Arc::new(VerifiedCookieCache::new()),
            challenge_engine: Arc::new(ChallengeEngine::new()),
            social_limiter: Arc::new(SubnetRateLimiter::new()),
            session_limiter: Arc::new(SessionRouteRateLimiter::new()),
            api_shield: Arc::new(DynamicApiShield::new()),
            fcrdns,
            bot_feeds: Arc::new(initial_bot_feeds),
            geoip: Arc::new(initial_geoip),
            metrics,
            admin_creds,
            telemetry_store: TelemetrySnapshotStore::in_memory(),
            tls_listener: ListenerTlsReloadHandle::Unbound,
            event_log: new_shared_event_log_sink(),
            upstream: UpstreamClient::new(),
        }
    }

    /// Records an intercept in the 200-entry UI ring buffer and non-blockingly enqueues a `JSONL`
    /// stream event when `[logging] event_log != "off"` (`0 ns` when `"off"`).
    pub(crate) fn record_intercept_and_emit(
        &self,
        config: &SilkGateConfig,
        event: InterceptEvent<'_>,
    ) -> u64 {
        let record_id = self.metrics.record_intercept(event);
        if config.logging.event_log != EventLogMode::Off {
            self.event_log
                .emit_intercept(&config.logging, record_id, &event, &self.metrics);
        }
        record_id
    }

    /// Replaces the active [`GeoIpResolver`] (used by synthetic `.mmdb` integration tests).
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<GeoIpResolver>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Attaches a persistent disk-backed [`AdminCredentialManager`] for same-port Web Admin mounting.
    #[must_use]
    pub fn with_admin_credentials(mut self, admin_creds: Arc<AdminCredentialManager>) -> Self {
        self.admin_creds = admin_creds;
        self
    }

    /// Attaches a persistent disk-backed [`TelemetrySnapshotStore`] for same-port Web Admin actions.
    #[must_use]
    pub fn with_telemetry_store(mut self, telemetry_store: Arc<TelemetrySnapshotStore>) -> Self {
        self.telemetry_store = telemetry_store;
        self
    }

    /// Attaches the bound listener's [`ListenerTlsReloadHandle`] so Web Admin edits can hot-swap TLS certificates.
    #[must_use]
    pub fn with_tls_listener(mut self, tls_listener: ListenerTlsReloadHandle) -> Self {
        self.tls_listener = tls_listener;
        self
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ProxyRuntime>();
};

/// Pre-resolved connection and protocol security signals passed to `/__silkgate/*` endpoints.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestSecurityContext {
    pub(crate) client_ip: std::net::IpAddr,
    pub(crate) is_https: bool,
    pub(crate) via_trusted_proxy: bool,
    pub(crate) subnet: CanonicalSubnet,
    pub(crate) proto_hash: ProtocolProfileHash,
    pub(crate) tls_contradiction: bool,
}

/// Top-level `Hyper 1.x` service handler processing gateway endpoints, `ForwardAuth`, challenges, and streaming proxy.
///
/// # Errors
///
/// Infallible (`Result<_, Infallible>`); all upstream or request failures map to structured HTTP responses.
pub async fn handle_proxy_request(
    runtime: Arc<ProxyRuntime>,
    transport: PeerTransport,
    native_tls: Option<Arc<NativeTlsProfile>>,
    request: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    if has_smuggling_framing_anomaly(request.version(), request.headers()) {
        runtime.metrics.inc_challenge_rejected();
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"silkgate_malformed_framing"}"#,
        ));
    }

    let config = runtime.config.load();
    let client = resolve_client_identity(transport, request.headers(), &config);
    let raw_request_host = resolve_effective_request_host(
        request.headers(),
        request.uri(),
        client.via_trusted_proxy,
        &config,
    );
    let normalized_request_host =
        raw_request_host.and_then(crate::core::route_policy::normalize_request_host);
    let subnet = CanonicalSubnet::from_ip(client.client_ip);
    let strict_subnet = config.security.strict_ip_binding.then_some(subnet);
    let (effective_native_tls, allow_proxy_tls) =
        resolve_tls_fingerprint_inputs(&client, native_tls.as_deref());
    if is_misdirected_direct_tls_request(
        &config,
        &runtime.tls_listener,
        effective_native_tls,
        raw_request_host,
        normalized_request_host.as_deref(),
    ) {
        return Ok(json_response(
            StatusCode::MISDIRECTED_REQUEST,
            r#"{"error":"silkgate_misdirected_request"}"#,
        ));
    }
    let fingerprint = extract_protocol_fingerprint(
        effective_native_tls,
        allow_proxy_tls,
        request.headers(),
        strict_subnet,
    );

    let security = RequestSecurityContext {
        client_ip: client.client_ip,
        is_https: client.is_https,
        via_trusted_proxy: client.via_trusted_proxy,
        subnet,
        proto_hash: fingerprint.proto_hash,
        tls_contradiction: fingerprint.tls_contradiction,
    };

    let path = request.uri().path();
    if path.starts_with("/__silkgate/") {
        return Ok(handle_internal_endpoint(&runtime, &config, security, request).await);
    }

    if config.admin.enabled
        && let Some(admin_match) = match_same_port_admin(&runtime, path, request.uri().query())
    {
        if is_same_port_admin_ip_denied(&config, client.client_ip) {
            return Ok(forbidden_response(
                "silkgate_access_denied",
                &config.challenge,
            ));
        }
        drop(config);
        return Ok(dispatch_same_port_admin(&runtime, admin_match, client, request).await);
    }

    observe_proxy_forwarding_diagnostics(&runtime, &client);

    let decision = evaluate_gate_policy(
        &runtime,
        &config,
        GateEvalInput {
            client_ip: client.client_ip,
            subnet,
            proto_hash: fingerprint.proto_hash,
            request_host: normalized_request_host.as_deref(),
            method: request.method(),
            path,
            query: request.uri().query(),
            headers: request.headers(),
            is_navigation: is_browser_html_navigation(request.method(), request.headers()),
        },
    )
    .await;

    match decision {
        GateDecision::Forward(forward) => Ok(forward_verified_request(
            &runtime,
            &config,
            client,
            fingerprint.proto_hash,
            &forward,
            request,
        )
        .await),
        GateDecision::Deny403 => Ok(forbidden_response(
            "silkgate_access_denied",
            &config.challenge,
        )),
        GateDecision::RequireDynamicSig(reason) => Ok(dynamic_sig_required_response(reason)),
        GateDecision::RateLimited429 { retry_after_secs } => {
            Ok(session_rate_limited_response(retry_after_secs))
        }
        GateDecision::Challenge { level, record_id } => {
            if is_browser_html_navigation(request.method(), request.headers()) {
                let return_to = sanitize_return_to(
                    request
                        .uri()
                        .path_and_query()
                        .map_or("/", http::uri::PathAndQuery::as_str),
                );
                let accept_language =
                    header_str(request.headers(), header::ACCEPT_LANGUAGE.as_str());
                let challenge = runtime.challenge_engine.issue_challenge(
                    &runtime.master_secret,
                    unix_now_ms(),
                    level,
                    fingerprint.proto_hash,
                );
                runtime
                    .metrics
                    .bind_challenge_nonce(record_id, challenge.nonce);
                Ok(render_challenge_html_response(
                    &challenge,
                    ChallengeRenderContext {
                        return_to: &return_to,
                        accept_language,
                        default_locale: config.default_locale(),
                        page_config: &config.challenge,
                    },
                ))
            } else {
                Ok(api_verification_required_response(true))
            }
        }
    }
}

fn resolve_tls_fingerprint_inputs<'a>(
    client: &ResolvedClient,
    native_tls: Option<&'a NativeTlsProfile>,
) -> (Option<&'a NativeTlsProfile>, bool) {
    match client.tls_source {
        TlsFingerprintSource::DirectOrProxyPassthrough => (native_tls, client.via_trusted_proxy),
        TlsFingerprintSource::ProxyPassthroughOrHttp => (None, client.via_trusted_proxy),
        TlsFingerprintSource::HttpTraitsOnly => (None, false),
    }
}

fn is_misdirected_direct_tls_request(
    config: &SilkGateConfig,
    tls_listener: &ListenerTlsReloadHandle,
    effective_native_tls: Option<&NativeTlsProfile>,
    raw_request_host: Option<&str>,
    normalized_request_host: Option<&str>,
) -> bool {
    let Some(tls_profile) = effective_native_tls else {
        return false;
    };
    if (tls_profile.sni_server_name.is_some() || config.has_multi_domain_policy())
        && normalized_request_host.is_none()
    {
        return true;
    }
    if tls_profile.sni_server_name.is_some()
        && tls_profile.sni_server_name.as_deref() == normalized_request_host
    {
        return false;
    }
    if let (Some(handshake_sha), Some(target_sha)) = (
        tls_profile.handshake_cert_sha256,
        tls_listener.active_cert_sha256_for_host(raw_request_host),
    ) {
        return handshake_sha != target_sha;
    }
    let handshake_cert = config.resolve_tls_files_for_sni(tls_profile.sni_server_name.as_deref());
    let request_cert = config.resolve_tls_files_for_sni(raw_request_host);
    handshake_cert != request_cert
}

fn is_same_port_admin_ip_denied(config: &SilkGateConfig, client_ip: std::net::IpAddr) -> bool {
    !client_ip.is_loopback()
        && !config.security.is_allowed_ip(client_ip)
        && config.security.is_denied_ip(client_ip)
}

fn observe_proxy_forwarding_diagnostics(runtime: &ProxyRuntime, client: &ResolvedClient) {
    if let Some(observation) = client.untrusted_peer_observation {
        runtime
            .metrics
            .diagnostics
            .observe_untrusted_peer(observation);
    } else if client.missing_forwarded_proto {
        runtime
            .metrics
            .diagnostics
            .observe_missing_forwarded_proto();
    } else if client.via_trusted_proxy {
        runtime
            .metrics
            .diagnostics
            .observe_present_forwarded_proto();
    }
}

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

fn is_streaming_origin_response(response: &Response<ProxyBody>) -> bool {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return true;
    }
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|mime| mime.to_ascii_lowercase().contains("text/event-stream"))
}

async fn forward_verified_request(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    client: ResolvedClient,
    proto_hash: ProtocolProfileHash,
    forward: &ForwardDecision,
    request: Request<Incoming>,
) -> Response<ProxyBody> {
    let request_path = request.uri().path().to_owned();
    let raw_request_host = resolve_effective_request_host(
        request.headers(),
        request.uri(),
        client.via_trusted_proxy,
        config,
    )
    .map(str::to_owned);
    let normalized_host = raw_request_host
        .as_deref()
        .and_then(crate::core::route_policy::normalize_request_host);
    let route_key = match (config.has_multi_domain_policy(), normalized_host.as_deref()) {
        (true, Some(host_label)) => format!("{host_label}{request_path}"),
        _ => request_path.clone(),
    };
    let static_mime_guard = forward.unverified_static_guess.then(|| {
        UnverifiedStaticMimeGuard::capture(
            client.client_ip,
            proto_hash,
            request.method(),
            request.headers(),
        )
    });
    let origin = config.resolve_upstream_for_host(raw_request_host.as_deref());
    let identity_headers = config
        .server
        .expose_identity_headers
        .then(|| forward.as_identity_headers());
    let started = Instant::now();
    let mut response = runtime
        .upstream
        .forward_to_origin(request, origin, client, identity_headers)
        .await;
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    runtime.metrics.record_route_latency(&route_key, elapsed_us);
    let is_error = response.status().is_server_error();
    if is_error {
        runtime.metrics.inc_upstream_error();
    }
    if config.gearbox.enabled && !is_streaming_origin_response(&response) {
        runtime
            .metrics
            .gearbox
            .record_origin_sample(unix_now_secs(), elapsed_us, is_error);
    }
    if let Some(guard) = &static_mime_guard {
        let content_type = header_str(response.headers(), header::CONTENT_TYPE.as_str());
        if is_dynamic_mime_for_static_asset(response.status().is_success(), content_type)
            && evaluate_unverified_static_mime_leak(
                runtime,
                config,
                guard,
                normalized_host.as_deref(),
                &request_path,
            )
        {
            drop(response);
            return api_verification_required_response(true);
        }
    }
    if config.bots.emit_content_signals
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
        && !response.headers().contains_key("content-signal")
    {
        response.headers_mut().insert(
            "content-signal",
            HeaderValue::from_static(crate::core::agent_readiness::content_signal_header_value(
                &config.bots,
            )),
        );
    }
    if let Some((session_id, assurance)) = forward.renew_cookie
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
    {
        attach_pass_cookie(
            response.headers_mut(),
            &runtime.master_secret,
            config,
            PassCookieAttachContext {
                session_id,
                assurance,
                proto_hash,
                is_https: client.is_https,
                request_host: raw_request_host.as_deref(),
            },
        );
    }
    response
}
