//! Zero-buffer streaming `Hyper 1.x` reverse proxy preserving `SSE` (`text/event-stream`) and `101 WebSocket`
//! upgrades across `http://`, `https://` (custom CA / `target_sni` / `target_insecure_skip_verify`), and `unix://` origins.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig as RustlsClientConfig;

use super::audit_body::MeasuredRequestBody;
use super::rfc9110::{
    UpstreamHostPolicy, UpstreamIdentityHeaders, is_safe_get_upgrade_request,
    prepare_upstream_request_headers, sanitize_upstream_response_headers,
    sanitize_upstream_upgrade_response_headers, stamp_upstream_identity_headers,
};
use super::trusted_ip::ResolvedClient;
use super::upstream_tls::{
    UpstreamConnector, build_upstream_tls_client_config, connect_direct_upgrade_stream,
    encode_unix_pool_uri,
};
use crate::config::{ResolvedUpstreamOrigin, ServerConfig, UpstreamTarget};

/// Boxed streaming HTTP body carrying upstream chunks zero-buffer without full-response buffering.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Wraps an in-memory [`Bytes`] buffer into a [`ProxyBody`].
#[must_use]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransportCacheKey {
    reload_epoch: u64,
    ca_cert_file: Option<PathBuf>,
    insecure_skip_verify: bool,
    target_sni: Option<String>,
}

impl TransportCacheKey {
    fn from_origin(origin: ResolvedUpstreamOrigin<'_>, reload_epoch: u64) -> Self {
        Self {
            reload_epoch,
            ca_cert_file: origin.target_ca_cert_file.map(PathBuf::from),
            insecure_skip_verify: origin.target_insecure_skip_verify,
            target_sni: origin.target_sni.map(str::to_owned),
        }
    }

    fn shares_trust_store(&self, other: &Self) -> bool {
        self.reload_epoch == other.reload_epoch
            && self.ca_cert_file == other.ca_cert_file
            && self.insecure_skip_verify == other.insecure_skip_verify
    }
}

const UPSTREAM_POOL_SHARDS: usize = 8;
const MAX_CACHED_UPSTREAM_TRANSPORTS: usize = 256;

#[derive(Debug)]
struct CachedTransport {
    key: TransportCacheKey,
    tls_config: Arc<RustlsClientConfig>,
    clients: [Client<UpstreamConnector, MeasuredRequestBody>; UPSTREAM_POOL_SHARDS],
    next_shard: AtomicUsize,
}

impl CachedTransport {
    fn build(key: TransportCacheKey, tls_config: Arc<RustlsClientConfig>) -> Self {
        let clients = std::array::from_fn(|_| {
            Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(32)
                .build(UpstreamConnector {
                    tls_config: Arc::clone(&tls_config),
                    override_sni: key.target_sni.clone(),
                })
        });
        Self {
            key,
            tls_config,
            clients,
            next_shard: AtomicUsize::new(0),
        }
    }

    fn pick_client(&self) -> Option<&Client<UpstreamConnector, MeasuredRequestBody>> {
        let idx = self.next_shard.fetch_add(1, Ordering::Relaxed) % UPSTREAM_POOL_SHARDS;
        self.clients.get(idx)
    }
}

/// Pooled `Hyper 1.x` client forwarding verified traffic to `http://`, `https://`, or `unix://` origins
/// with wait-free `ArcSwap` hot-reloading across multi-site upstream TLS settings.
#[derive(Debug, Clone)]
pub struct UpstreamClient {
    transports: Arc<ArcSwap<Vec<Arc<CachedTransport>>>>,
    reload_epoch: Arc<AtomicU64>,
}

impl Default for UpstreamClient {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamClient {
    /// Creates a pooled HTTP/HTTPS/Unix upstream reverse-proxy client using `Rustls` native roots.
    #[must_use]
    pub fn new() -> Self {
        let default_key = TransportCacheKey {
            reload_epoch: 0,
            ca_cert_file: None,
            insecure_skip_verify: false,
            target_sni: None,
        };
        let tls_config = build_upstream_tls_client_config(None, false).unwrap_or_else(|_| {
            Arc::new(
                RustlsClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )
        });
        let initial = Arc::new(CachedTransport::build(default_key, tls_config));
        Self {
            transports: Arc::new(ArcSwap::from_pointee(vec![initial])),
            reload_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Invalidates cached upstream TLS trust stores across configuration reloads so same-path CA
    /// bundle replacements take effect on the very next upstream request (`0` hot-path `stat()` calls).
    pub fn notify_config_reloaded(&self) {
        self.reload_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Streams `req` to `server.target` with zero payload mutation, preserving `SSE` flush and `101 WebSocket` tunnels.
    pub async fn forward(
        &self,
        req: Request<Incoming>,
        server: &ServerConfig,
        client: ResolvedClient,
        identity_headers: Option<UpstreamIdentityHeaders<'_>>,
    ) -> Response<ProxyBody> {
        self.forward_to_origin(
            req,
            ResolvedUpstreamOrigin::from(server),
            client,
            identity_headers,
        )
        .await
    }

    /// Streams `req` to a host-resolved [`ResolvedUpstreamOrigin`] (`[[sites]]` or fallback `[server]`).
    pub async fn forward_to_origin(
        &self,
        req: Request<Incoming>,
        origin: ResolvedUpstreamOrigin<'_>,
        client: ResolvedClient,
        identity_headers: Option<UpstreamIdentityHeaders<'_>>,
    ) -> Response<ProxyBody> {
        self.forward_measured_to_origin(
            req.map(MeasuredRequestBody::passthrough),
            origin,
            client,
            identity_headers,
        )
        .await
    }

    /// Streams a measured [`MeasuredRequestBody`] request to `origin` without payload buffering.
    pub(crate) async fn forward_measured_to_origin(
        &self,
        mut req: Request<MeasuredRequestBody>,
        origin: ResolvedUpstreamOrigin<'_>,
        client: ResolvedClient,
        identity_headers: Option<UpstreamIdentityHeaders<'_>>,
    ) -> Response<ProxyBody> {
        let Ok(target) = UpstreamTarget::parse(origin.target) else {
            return gateway_error_response(StatusCode::BAD_GATEWAY, "invalid upstream target URI");
        };
        let Ok(active_transport) = self.resolve_transport(origin) else {
            return gateway_error_response(
                StatusCode::BAD_GATEWAY,
                "failed to configure upstream TLS trust store",
            );
        };

        let incoming_authority = req
            .uri()
            .authority()
            .map(|authority| authority.as_str().to_owned());
        let host_policy = UpstreamHostPolicy {
            upstream_authority: target.authority_str(),
            incoming_authority: incoming_authority.as_deref(),
            preserve_host: origin.preserve_host,
            target_host: origin.target_host,
        };

        if is_safe_get_upgrade_request(req.method(), req.headers()) {
            return forward_websocket_upgrade(
                &mut req,
                &target,
                &active_transport.tls_config,
                origin.target_sni,
                host_policy,
                client,
                identity_headers,
            )
            .await;
        }

        let Some(target_uri) = rewrite_upstream_uri(&target, req.uri()) else {
            return gateway_error_response(
                StatusCode::BAD_GATEWAY,
                "failed to construct upstream URI",
            );
        };

        *req.uri_mut() = target_uri;
        *req.version_mut() = http::Version::HTTP_11;
        prepare_upstream_request_headers(req.headers_mut(), host_policy, client, false);
        if let Some(identity) = identity_headers {
            stamp_upstream_identity_headers(req.headers_mut(), identity);
        }

        let Some(pooled_client) = active_transport.pick_client() else {
            return gateway_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream transport pool unavailable",
            );
        };
        match pooled_client.request(req).await {
            Ok(mut upstream_res) => {
                sanitize_upstream_response_headers(upstream_res.headers_mut());
                upstream_res.map(BodyExt::boxed)
            }
            Err(_transport_err) => {
                // Intentionally omit per-request stderr writes on the hot path to prevent
                // synchronous log-flood amplification during origin outages; `handlers.rs`
                // records `metrics.inc_upstream_error()` and Auto-Gearbox health from the 502 status.
                gateway_error_response(StatusCode::BAD_GATEWAY, "upstream origin unreachable")
            }
        }
    }

    fn resolve_transport(
        &self,
        origin: ResolvedUpstreamOrigin<'_>,
    ) -> Result<Arc<CachedTransport>, ()> {
        let epoch = self.reload_epoch.load(Ordering::Acquire);
        let current = self.transports.load();
        let mut reusable_tls: Option<Arc<RustlsClientConfig>> = None;
        for entry in current.iter() {
            if entry.key.reload_epoch != epoch {
                continue;
            }
            let same_trust = entry.key.ca_cert_file.as_deref() == origin.target_ca_cert_file
                && entry.key.insecure_skip_verify == origin.target_insecure_skip_verify;
            if same_trust && entry.key.target_sni.as_deref() == origin.target_sni {
                return Ok(Arc::clone(entry));
            }
            if same_trust && reusable_tls.is_none() {
                reusable_tls = Some(Arc::clone(&entry.tls_config));
            }
        }
        drop(current);

        let desired_key = TransportCacheKey::from_origin(origin, epoch);
        let tls_config = match reusable_tls {
            Some(existing_tls) => existing_tls,
            None => build_upstream_tls_client_config(
                desired_key.ca_cert_file.as_deref(),
                desired_key.insecure_skip_verify,
            )
            .map_err(|_| ())?,
        };
        let rebuilt = Arc::new(CachedTransport::build(desired_key, tls_config));
        let mut selected = Arc::clone(&rebuilt);

        self.transports.rcu(|current_list| {
            if let Some(existing) = current_list.iter().find(|item| item.key == rebuilt.key) {
                selected = Arc::clone(existing);
                return Arc::clone(current_list);
            }
            selected = Arc::clone(&rebuilt);
            let mut next_list: Vec<Arc<CachedTransport>> = current_list
                .iter()
                .filter(|item| {
                    item.key.reload_epoch == rebuilt.key.reload_epoch && item.key != rebuilt.key
                })
                .cloned()
                .collect();
            if next_list.len() >= MAX_CACHED_UPSTREAM_TRANSPORTS {
                let shared_trust_check = rebuilt.key.clone();
                if let Some(evict_pos) = next_list
                    .iter()
                    .position(|item| item.key.shares_trust_store(&shared_trust_check))
                {
                    next_list.remove(evict_pos);
                } else {
                    next_list.remove(0);
                }
            }
            next_list.push(Arc::clone(&rebuilt));
            Arc::new(next_list)
        });
        Ok(selected)
    }
}

async fn forward_websocket_upgrade(
    req: &mut Request<MeasuredRequestBody>,
    target: &UpstreamTarget,
    tls_config: &Arc<RustlsClientConfig>,
    override_sni: Option<&str>,
    host_policy: UpstreamHostPolicy<'_>,
    client: ResolvedClient,
    identity_headers: Option<UpstreamIdentityHeaders<'_>>,
) -> Response<ProxyBody> {
    let Ok(upstream_stream) = connect_direct_upgrade_stream(target, tls_config, override_sni).await
    else {
        return gateway_error_response(
            StatusCode::BAD_GATEWAY,
            "failed to connect upstream upgrade socket",
        );
    };

    let path_and_query = build_joined_path_and_query(target.base_path(), req.uri());
    let Ok(relative_uri) = Uri::from_str(&path_and_query) else {
        return gateway_error_response(StatusCode::BAD_GATEWAY, "invalid upgrade relative URI");
    };

    // Capture client upgrade handle BEFORE sending the handshake upstream.
    let client_on_upgrade = hyper::upgrade::on(&mut *req);

    let mut out_builder = Request::builder()
        .method(req.method().clone())
        .uri(relative_uri)
        .version(http::Version::HTTP_11);

    if let Some(out_headers) = out_builder.headers_mut() {
        *out_headers = req.headers().clone();
        prepare_upstream_request_headers(out_headers, host_policy, client, true);
        if let Some(identity) = identity_headers {
            stamp_upstream_identity_headers(out_headers, identity);
        }
    }

    let Ok(out_req) = out_builder.body(Full::new(Bytes::new())) else {
        return gateway_error_response(StatusCode::BAD_GATEWAY, "failed to build upgrade request");
    };

    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(upstream_stream).await
    else {
        return gateway_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream HTTP/1.1 upgrade handshake failed",
        );
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });

    let Ok(mut upstream_res) = sender.send_request(out_req).await else {
        return gateway_error_response(StatusCode::BAD_GATEWAY, "upstream rejected upgrade");
    };

    if upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_res);
        sanitize_upstream_upgrade_response_headers(upstream_res.headers_mut());
        tokio::spawn(async move {
            if let Ok((client_io, upstream_io)) =
                tokio::try_join!(client_on_upgrade, upstream_on_upgrade)
            {
                let mut client_stream = TokioIo::new(client_io);
                let mut upstream_tunnel = TokioIo::new(upstream_io);
                let _ =
                    tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_tunnel).await;
            }
        });
    } else {
        sanitize_upstream_response_headers(upstream_res.headers_mut());
    }

    upstream_res.map(BodyExt::boxed)
}

fn rewrite_upstream_uri(target: &UpstreamTarget, incoming: &Uri) -> Option<Uri> {
    let joined = build_joined_path_and_query(target.base_path(), incoming);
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

fn build_joined_path_and_query(base_path: &str, incoming: &Uri) -> String {
    let base_prefix = base_path.trim_end_matches('/');
    let raw_path_and_query = incoming
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    // Normalize RFC 9110 §9.3.7 asterisk-form (`OPTIONS *`) to origin-form `/` for upstream URIs.
    let request_path_and_query = if raw_path_and_query == "*" {
        "/"
    } else {
        raw_path_and_query
    };
    if base_prefix.is_empty() {
        return if request_path_and_query.starts_with('/') {
            request_path_and_query.to_owned()
        } else {
            format!("/{request_path_and_query}")
        };
    }
    if request_path_and_query.starts_with('/') {
        format!("{base_prefix}{request_path_and_query}")
    } else {
        format!("{base_prefix}/{request_path_and_query}")
    }
}

fn gateway_error_response(status: StatusCode, detail_message: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": "silkgate_bad_gateway",
        "detail": detail_message,
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(full_body(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}
