//! On-demand control-plane origin scanner probing `/robots.txt`, `/llms.txt`, `/llms-full.txt`,
//! `/.well-known/api-catalog`, and `/.well-known/mcp.json` (`0` background threads, `0` hot-path parsing).

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use silkgate_proto::GateLevel;

use super::api::{AdminBody, AdminState, admin_error_json, admin_json};
use super::auth_api::AdminRequestContext;
use crate::config::{SilkGateConfig, UpstreamTarget};
use crate::core::agent_readiness::{
    OriginDiscoveryInput, analyze_origin_discovery, is_authentic_discovery_payload,
};
use crate::core::cookie::{CanonicalSubnet, mint_tiered_pass_cookie};
use crate::proxy::fingerprint::extract_protocol_fingerprint;
use crate::proxy::handlers::{header_str, resolve_effective_request_host, unix_now_secs};
use crate::proxy::upstream_tls::{
    UpstreamConnector, build_upstream_tls_client_config, encode_unix_pool_uri,
};

const DISCOVERY_USER_AGENT: &str = "SilkGate-Origin-Discovery/1.0";
const MAX_DISCOVERY_FILE_BYTES: usize = 64 * 1024;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);

type ProbeClient = Client<UpstreamConnector, Full<Bytes>>;

struct ProbeOutcome {
    transport_reachable: bool,
    authentic_body: Option<String>,
}

/// Probes the configured upstream origin on-demand and returns an `OriginAgentDiscoveryReport`.
pub(super) async fn handle_post_discover_origin(
    state: &AdminState,
    config: &SilkGateConfig,
    context: &AdminRequestContext,
    request_uri: &Uri,
    request_headers: &HeaderMap,
) -> Response<AdminBody> {
    let Ok(target) = UpstreamTarget::parse(&config.server.target) else {
        return admin_error_json(StatusCode::BAD_GATEWAY, "invalid_upstream_target");
    };
    let Ok(tls_config) = build_upstream_tls_client_config(
        config.server.target_ca_cert_file.as_deref(),
        config.server.target_insecure_skip_verify,
    ) else {
        return admin_error_json(StatusCode::BAD_GATEWAY, "upstream_tls_config_failed");
    };

    let client: ProbeClient = Client::builder(TokioExecutor::new()).build(UpstreamConnector {
        tls_config: Arc::clone(&tls_config),
        override_sni: config.server.target_sni.clone(),
    });

    let public_host = resolve_effective_request_host(
        request_headers,
        request_uri,
        context.via_trusted_proxy,
        config,
    )
    .filter(|candidate| Authority::from_str(candidate).is_ok())
    .map(str::to_owned);

    let upstream_host = config
        .server
        .target_host
        .as_deref()
        .filter(|candidate| Authority::from_str(candidate).is_ok())
        .or_else(|| {
            config
                .server
                .preserve_host
                .then_some(public_host.as_deref())
                .flatten()
        })
        .or_else(|| target.authority_str())
        .unwrap_or("localhost");

    let expected_host = public_host
        .clone()
        .or_else(|| config.server.target_host.clone())
        .or_else(|| target.authority_str().map(str::to_owned));

    let loopback_cookie = build_loopback_probe_cookie(state, config, &target);
    let cookie_ref = loopback_cookie.as_deref();

    let (robots_res, llms_res, llms_full_res, catalog_res, mcp_res) = tokio::join!(
        probe_single_endpoint(&client, &target, upstream_host, cookie_ref, "/robots.txt"),
        probe_single_endpoint(&client, &target, upstream_host, cookie_ref, "/llms.txt"),
        probe_single_endpoint(
            &client,
            &target,
            upstream_host,
            cookie_ref,
            "/llms-full.txt"
        ),
        probe_single_endpoint(
            &client,
            &target,
            upstream_host,
            cookie_ref,
            "/.well-known/api-catalog"
        ),
        probe_single_endpoint(
            &client,
            &target,
            upstream_host,
            cookie_ref,
            "/.well-known/mcp.json"
        ),
    );

    let any_reachable = robots_res.transport_reachable
        || llms_res.transport_reachable
        || llms_full_res.transport_reachable
        || catalog_res.transport_reachable
        || mcp_res.transport_reachable;

    if !any_reachable {
        return admin_error_json(StatusCode::BAD_GATEWAY, "origin_unreachable");
    }

    let report = analyze_origin_discovery(
        &OriginDiscoveryInput {
            expected_host,
            robots_txt: robots_res.authentic_body,
            llms_txt: llms_res.authentic_body,
            has_llms_full_txt: llms_full_res.authentic_body.is_some(),
            has_api_catalog: catalog_res.authentic_body.is_some(),
            has_mcp_json: mcp_res.authentic_body.is_some(),
        },
        &config.bots,
        &config.routes,
        config.security.exempt_static_assets,
    );

    let body = serde_json::to_string(&report).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

fn build_loopback_probe_cookie(
    state: &AdminState,
    config: &SilkGateConfig,
    target: &UpstreamTarget,
) -> Option<String> {
    let is_loopback = match target {
        UpstreamTarget::Http(uri) | UpstreamTarget::Https(uri) => {
            uri.host().is_some_and(is_loopback_host)
        }
        UpstreamTarget::Unix(_) => false,
    };
    if !is_loopback {
        return None;
    }

    let mut probe_headers = HeaderMap::new();
    probe_headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static(DISCOVERY_USER_AGENT),
    );
    probe_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );

    let strict_subnet = config
        .security
        .strict_ip_binding
        .then(|| CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let fingerprint = extract_protocol_fingerprint(None, false, &probe_headers, strict_subnet);
    let token = mint_tiered_pass_cookie(
        &state.master_secret,
        unix_now_secs(),
        60,
        0x5347_4449_5343_4F56,
        fingerprint.proto_hash,
        GateLevel::Checkbox,
    );
    Some(format!("{}={token}", config.security.cookie_name))
}

fn is_loopback_host(raw_host: &str) -> bool {
    let unbracketed = raw_host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|addr| addr.is_loopback())
}

fn build_probe_uri(target: &UpstreamTarget, probe_path: &str) -> Option<Uri> {
    let base_prefix = target.base_path().trim_end_matches('/');
    let joined = if base_prefix.is_empty() {
        probe_path.to_owned()
    } else {
        format!("{base_prefix}{probe_path}")
    };
    match target {
        UpstreamTarget::Http(base) | UpstreamTarget::Https(base) => {
            let scheme = base.scheme()?.clone();
            let authority = base.authority()?.clone();
            Uri::builder()
                .scheme(scheme)
                .authority(authority)
                .path_and_query(joined.as_str())
                .build()
                .ok()
        }
        UpstreamTarget::Unix(socket_path) => encode_unix_pool_uri(socket_path, joined.as_str()),
    }
}

async fn probe_single_endpoint(
    client: &ProbeClient,
    target: &UpstreamTarget,
    upstream_host: &str,
    loopback_cookie: Option<&str>,
    probe_path: &str,
) -> ProbeOutcome {
    let Some(uri) = build_probe_uri(target, probe_path) else {
        return ProbeOutcome {
            transport_reachable: false,
            authentic_body: None,
        };
    };
    let Ok(host_header) = HeaderValue::from_str(upstream_host) else {
        return ProbeOutcome {
            transport_reachable: false,
            authentic_body: None,
        };
    };

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .version(http::Version::HTTP_11)
        .header(header::HOST, host_header)
        .header(header::USER_AGENT, DISCOVERY_USER_AGENT)
        .header(
            header::ACCEPT,
            "text/plain, text/markdown, application/json, application/xml;q=0.9, */*;q=0.5",
        )
        .header(header::ACCEPT_ENCODING, "identity");

    if let Some(cookie_str) = loopback_cookie
        && let Ok(cookie_val) = HeaderValue::from_str(cookie_str)
    {
        builder = builder.header(header::COOKIE, cookie_val);
    }

    let Ok(request) = builder.body(Full::new(Bytes::new())) else {
        return ProbeOutcome {
            transport_reachable: false,
            authentic_body: None,
        };
    };

    let fetch_future = async {
        let response = client.request(request).await.ok()?;
        let is_2xx = response.status().is_success();
        let content_type =
            header_str(response.headers(), header::CONTENT_TYPE.as_str()).map(str::to_owned);
        if !is_2xx {
            return Some(ProbeOutcome {
                transport_reachable: true,
                authentic_body: None,
            });
        }
        let limited = Limited::new(response.into_body(), MAX_DISCOVERY_FILE_BYTES);
        let Ok(collected) = limited.collect().await else {
            return Some(ProbeOutcome {
                transport_reachable: true,
                authentic_body: None,
            });
        };
        let raw_bytes = collected.to_bytes();
        let authentic_body =
            if is_authentic_discovery_payload(true, content_type.as_deref(), &raw_bytes) {
                std::str::from_utf8(&raw_bytes).ok().map(str::to_owned)
            } else {
                None
            };
        Some(ProbeOutcome {
            transport_reachable: true,
            authentic_body,
        })
    };

    tokio::time::timeout(DISCOVERY_TIMEOUT, fetch_future)
        .await
        .ok()
        .flatten()
        .unwrap_or(ProbeOutcome {
            transport_reachable: false,
            authentic_body: None,
        })
}
