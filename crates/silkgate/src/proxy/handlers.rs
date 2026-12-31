//! Core HTTP request pipeline, shared data-plane runtime, cookie attachment, and origin dispatch.

use std::sync::Arc;

use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;

use super::acme_manager::AcmeManager;
use super::acme_redirect::try_handle_builtin_acme_http01;
pub(crate) use super::admin_mount::{
    IngressTrace, InterceptHttpContext, api_verification_required_response,
    dynamic_sig_required_response, dynamic_sig_subrequest_response, finalize_gateway_response,
    header_str, json_response, session_rate_limited_response, unix_now_ms, unix_now_secs,
};
use super::admin_mount::{
    build_ingress_trace, dispatch_same_port_admin, match_same_port_admin,
    reject_malformed_framing_request,
};
use super::bot_feeds::BotFeedManager;
use super::cors_sig::{resolve_authorized_sibling_cors_origin, stamp_gateway_sibling_cors_headers};
use super::event_log::{EventLogSink, new_shared_event_log_sink};
use super::fcrdns::FcrDnsVerifier;
use super::fingerprint::{
    NativeTlsProfile, compute_tier3_http_profile_hash, extract_protocol_fingerprint,
};
use super::forward_auth::{
    ChallengeRenderContext, forbidden_response, handle_internal_endpoint,
    render_challenge_html_response,
};
use super::forward_origin::{
    ForwardTransportMeta, forward_verified_request, resolve_http_proto_label,
    resolve_tls_tier_label,
};
use super::gate_eval::{GateDecision, GateEvalInput, evaluate_gate_policy};
use super::geoip::GeoIpResolver;
use super::reverse_proxy::{ProxyBody, UpstreamClient};
use super::rfc9110::has_smuggling_framing_anomaly;
use super::sni_tls::ListenerTlsReloadHandle;
use super::trusted_ip::{
    PeerTransport, ResolvedClient, TlsFingerprintSource, resolve_client_identity_with_feeds,
    resolve_rfc7239_forwarded,
};
use crate::admin::credentials::AdminCredentialManager;
use crate::admin::telemetry_store::TelemetrySnapshotStore;
use crate::config::{ConfigStore, EventLogMode, LogDetail, MasterSecret, SilkGateConfig};
use crate::core::api_shield::{DynamicApiShield, SessionRouteRateLimiter};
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
    /// Built-in automatic ACME (`RFC 8555` / `RFC 8737`) certificate and challenge manager.
    pub acme: Arc<AcmeManager>,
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
        let initial_bot_feeds = BotFeedManager::from_config_with_cdn(
            &initial_snapshot.bots,
            initial_snapshot.server.trust_cloudflare_ips,
        );
        let initial_acme = AcmeManager::from_config(&initial_snapshot);
        metrics.reconcile_site_trends(&initial_snapshot.configured_site_trend_keys());
        drop(initial_snapshot);
        let admin_creds = AdminCredentialManager::unconfigured_placeholder();
        let event_log = new_shared_event_log_sink();
        event_log.bind_metrics(&metrics);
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
            acme: Arc::new(initial_acme),
            event_log,
            upstream: UpstreamClient::new(),
        }
    }

    /// Records an intercept and emits a `JSONL` event enriched with HTTP status and `forensic` fields.
    pub(crate) fn record_intercept_with_http_context(
        &self,
        config: &SilkGateConfig,
        event: InterceptEvent<'_>,
        ctx: InterceptHttpContext<'_>,
    ) -> u64 {
        let record_id = self
            .metrics
            .record_intercept_for_site(event, ctx.site_trend_key);
        if config.logging.event_log != EventLogMode::Off {
            let is_forensic = config.logging.detail == LogDetail::Forensic;
            let referer = if is_forensic {
                ctx.headers
                    .and_then(|hdrs| header_str(hdrs, header::REFERER.as_str()))
                    .unwrap_or("")
            } else {
                ""
            };
            let tag_buf;
            let session_tag = if is_forensic && let Some(sid) = ctx.session_id {
                tag_buf = super::audit_format::compute_session_tag(&self.master_secret, sid);
                std::str::from_utf8(&tag_buf).ok()
            } else {
                None
            };
            self.event_log.emit_intercept_detailed(
                &config.logging,
                record_id,
                &event,
                ctx.site_trend_key.unwrap_or(""),
                ctx.status,
                ctx.request_id,
                ctx.query,
                referer,
                ctx.proto,
                ctx.tls_tier,
                session_tag,
                &self.metrics,
            );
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

    /// Attaches a pre-initialized [`AcmeManager`] shared with the startup TLS loader and reconciler.
    #[must_use]
    pub fn with_acme(mut self, acme: Arc<AcmeManager>) -> Self {
        self.acme = acme;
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
    pub(crate) tier3_fallback_hash: Option<ProtocolProfileHash>,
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
    let config = runtime.config.load();
    let client = resolve_client_identity_with_feeds(
        transport,
        request.headers(),
        &config,
        Some(&runtime.bot_feeds),
    );
    let trace = build_ingress_trace(&config, &client, request.headers());
    let raw_request_host = resolve_effective_request_host(
        request.headers(),
        request.uri(),
        client.via_trusted_proxy,
        &config,
    );
    let normalized_request_host =
        raw_request_host.and_then(crate::core::route_policy::normalize_request_host);
    let site_trend_key = config.resolve_site_trend_key(normalized_request_host.as_deref());

    if has_smuggling_framing_anomaly(request.version(), request.headers()) {
        return Ok(reject_malformed_framing_request(
            &runtime,
            &config,
            &client,
            &trace,
            normalized_request_host.as_deref(),
            site_trend_key,
            &request,
        ));
    }

    let subnet = CanonicalSubnet::from_ip(client.client_ip);
    let strict_subnet = config.security.strict_ip_binding.then_some(subnet);
    let (effective_native_tls, allow_proxy_tls) =
        resolve_tls_fingerprint_inputs(&client, native_tls.as_deref());
    if let Some(rejected) = reject_if_misdirected_direct_tls(
        &config,
        &runtime.tls_listener,
        effective_native_tls,
        raw_request_host,
        normalized_request_host.as_deref(),
        &trace.request_id,
    ) {
        return Ok(rejected);
    }
    let fingerprint = extract_protocol_fingerprint(
        effective_native_tls,
        allow_proxy_tls,
        request.headers(),
        strict_subnet,
    );
    let tier3_hash = compute_tier3_http_profile_hash(request.headers(), strict_subnet);
    let tier3_fallback_hash = (!fingerprint.tls_contradiction
        && tier3_hash != fingerprint.proto_hash)
        .then_some(tier3_hash);

    let security = RequestSecurityContext {
        client_ip: client.client_ip,
        is_https: client.is_https,
        via_trusted_proxy: client.via_trusted_proxy,
        subnet,
        proto_hash: fingerprint.proto_hash,
        tier3_fallback_hash,
        tls_contradiction: fingerprint.tls_contradiction,
    };

    let path = request.uri().path();
    if path.starts_with("/__silkgate/") {
        let resp = handle_internal_endpoint(&runtime, &config, security, &trace, request).await;
        return Ok(finalize_gateway_response(resp, &config, &trace.request_id));
    }
    if config.admin.enabled
        && let Some(admin_match) = match_same_port_admin(&runtime, path, request.uri().query())
    {
        return Ok(if is_same_port_admin_ip_denied(&config, client.client_ip) {
            forbidden_response("silkgate_access_denied", &config.challenge)
        } else {
            drop(config);
            dispatch_same_port_admin(&runtime, admin_match, client, request).await
        });
    }
    if let Some(acme_resp) = try_handle_builtin_acme_http01(&runtime.acme, request.method(), path) {
        return Ok(finalize_gateway_response(
            acme_resp,
            &config,
            &trace.request_id,
        ));
    }

    let proto_label = resolve_http_proto_label(
        request.headers(),
        request.version(),
        client.via_trusted_proxy,
    );
    let tls_tier_label =
        resolve_tls_tier_label(effective_native_tls, allow_proxy_tls, request.headers());

    observe_proxy_forwarding_diagnostics(&runtime, &client);

    let decision = evaluate_gate_policy(
        &runtime,
        &config,
        GateEvalInput {
            started_unix: trace.started_unix,
            request_id: &trace.request_id,
            site_trend_key,
            client_ip: client.client_ip,
            subnet,
            proto_hash: fingerprint.proto_hash,
            tier3_fallback_hash,
            request_host: normalized_request_host.as_deref(),
            method: request.method(),
            path,
            query: request.uri().query(),
            headers: request.headers(),
            proto: proto_label,
            tls_tier: tls_tier_label,
            is_navigation: is_browser_html_navigation(request.method(), request.headers()),
            defer_static_accounting: true,
            statuses: super::gate_eval::GateEvalStatusProfile::REVERSE_PROXY,
        },
    )
    .await;

    let response = dispatch_gate_decision(
        &runtime,
        &config,
        client,
        ForwardTransportMeta {
            proto_hash: fingerprint.proto_hash,
            proto_label,
            tls_tier_label,
        },
        &trace,
        decision,
        request,
    )
    .await;
    Ok(finalize_gateway_response(
        response,
        &config,
        &trace.request_id,
    ))
}

async fn dispatch_gate_decision(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    client: ResolvedClient,
    transport: ForwardTransportMeta,
    trace: &IngressTrace,
    decision: GateDecision,
    request: Request<Incoming>,
) -> Response<ProxyBody> {
    let normalized_host = resolve_effective_request_host(
        request.headers(),
        request.uri(),
        client.via_trusted_proxy,
        config,
    )
    .and_then(crate::core::route_policy::normalize_request_host);
    let sibling_cors_origin = resolve_authorized_sibling_cors_origin(
        config,
        request.headers(),
        normalized_host.as_deref(),
        client.is_https,
    )
    .map(str::to_owned);

    let mut response = match decision {
        GateDecision::Forward(forward) => {
            return forward_verified_request(
                runtime, config, client, transport, trace, &forward, request,
            )
            .await;
        }
        GateDecision::Deny403 => forbidden_response("silkgate_access_denied", &config.challenge),
        GateDecision::RequireDynamicSig(reason) => dynamic_sig_required_response(reason),
        GateDecision::RateLimited429 { retry_after_secs } => {
            session_rate_limited_response(retry_after_secs)
        }
        GateDecision::Challenge { level, record_id } => render_direct_challenge_or_api_403(
            runtime,
            config,
            transport.proto_hash,
            level,
            record_id,
            &request,
        ),
    };
    if let Some(origin) = sibling_cors_origin.as_deref() {
        stamp_gateway_sibling_cors_headers(response.headers_mut(), origin, false);
    }
    response
}

fn render_direct_challenge_or_api_403(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    proto_hash: ProtocolProfileHash,
    level: GateLevel,
    record_id: u64,
    request: &Request<Incoming>,
) -> Response<ProxyBody> {
    if !is_browser_html_navigation(request.method(), request.headers()) {
        return api_verification_required_response(true);
    }
    let return_to = sanitize_return_to(
        request
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str),
    );
    let accept_language = header_str(request.headers(), header::ACCEPT_LANGUAGE.as_str());
    let challenge = runtime.challenge_engine.issue_challenge(
        &runtime.master_secret,
        unix_now_ms(),
        level,
        proto_hash,
    );
    runtime
        .metrics
        .bind_challenge_nonce(record_id, challenge.nonce);
    render_challenge_html_response(
        &challenge,
        ChallengeRenderContext {
            return_to: &return_to,
            accept_language,
            default_locale: config.default_locale(),
            page_config: &config.challenge,
        },
    )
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

fn reject_if_misdirected_direct_tls(
    config: &SilkGateConfig,
    tls_listener: &ListenerTlsReloadHandle,
    effective_native_tls: Option<&NativeTlsProfile>,
    raw_request_host: Option<&str>,
    normalized_request_host: Option<&str>,
    request_id: &str,
) -> Option<Response<ProxyBody>> {
    let tls_profile = effective_native_tls?;
    let misdirected = if (tls_profile.sni_server_name.is_some() || config.has_multi_domain_policy())
        && normalized_request_host.is_none()
    {
        true
    } else if tls_profile.sni_server_name.is_some()
        && tls_profile.sni_server_name.as_deref() == normalized_request_host
    {
        false
    } else if let (Some(handshake_sha), Some(target_sha)) = (
        tls_profile.handshake_cert_sha256,
        tls_listener.active_cert_sha256_for_host(raw_request_host),
    ) {
        handshake_sha != target_sha
    } else {
        config.resolve_tls_files_for_sni(tls_profile.sni_server_name.as_deref())
            != config.resolve_tls_files_for_sni(raw_request_host)
    };
    misdirected.then(|| {
        finalize_gateway_response(
            json_response(
                StatusCode::MISDIRECTED_REQUEST,
                r#"{"error":"silkgate_misdirected_request"}"#,
            ),
            config,
            request_id,
        )
    })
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
