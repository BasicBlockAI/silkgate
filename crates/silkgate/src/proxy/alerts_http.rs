//! Outbound HTTP/HTTPS webhook transport client and IMDS-blocking socket DNS resolver.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use tower_service::Service;

use crate::core::alerts_format::{
    PreparedWebhookRequest, is_forbidden_webhook_ip, is_official_public_bot_host,
    verify_webhook_response,
};
use crate::core::bot_feeds::is_safe_remote_public_ip;

/// Outbound HTTP webhook connect + response timeout (`5 seconds`).
const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum response body read from a webhook endpoint (`16 KiB`).
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 16 * 1024;

/// Socket-level DNS resolver for outbound webhook calls that unconditionally blocks cloud instance
/// metadata (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`) and prevents
/// official public bot domains (`open.feishu.cn`, `api.telegram.org`, etc.) from resolving to private IPs.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WebhookDnsResolver;

impl Service<Name> for WebhookDnsResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "webhook DNS resolution returned zero addresses",
                ));
            }
            if resolved
                .iter()
                .any(|addr| is_forbidden_webhook_ip(addr.ip()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked webhook connection to link-local, cloud metadata, or reserved IP",
                ));
            }
            if is_official_public_bot_host(&host)
                && resolved
                    .iter()
                    .any(|addr| !is_safe_remote_public_ip(addr.ip()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked official bot webhook domain resolving to non-public IP",
                ));
            }
            Ok(resolved.into_iter())
        })
    }
}

pub(super) type WebhookHttpClient =
    Client<HttpsConnector<HttpConnector<WebhookDnsResolver>>, Full<Bytes>>;

pub(super) fn build_webhook_http_client() -> WebhookHttpClient {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut connector = HttpConnector::new_with_resolver(WebhookDnsResolver);
    connector.enforce_http(false);
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(Duration::from_secs(4)));

    let https = HttpsConnectorBuilder::new()
        .with_native_roots()
        .unwrap_or_else(|_| {
            HttpsConnectorBuilder::new().with_tls_config(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )
        })
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(connector);

    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(2)
        .build(https)
}

pub(super) async fn deliver_prepared_webhook(
    client: &WebhookHttpClient,
    prepared: &PreparedWebhookRequest,
) -> Result<(), String> {
    let uri: Uri = prepared
        .target_url
        .parse()
        .map_err(|_| String::from("malformed target webhook URI"))?;

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(
            header::USER_AGENT,
            concat!("SilkGate-Alerts/", env!("CARGO_PKG_VERSION")),
        );

    for (name_str, val_str) in &prepared.headers {
        let name = HeaderName::from_bytes(name_str.as_bytes())
            .map_err(|_| String::from("invalid webhook signature header name"))?;
        let val = HeaderValue::from_str(val_str)
            .map_err(|_| String::from("invalid webhook signature header value"))?;
        builder = builder.header(name, val);
    }

    let request = builder
        .body(Full::new(Bytes::copy_from_slice(&prepared.body)))
        .map_err(|err| format!("failed to construct webhook request: {err}"))?;

    let response = tokio::time::timeout(WEBHOOK_REQUEST_TIMEOUT, client.request(request))
        .await
        .map_err(|_| String::from("webhook request timed out after 5s"))?
        .map_err(|err| format!("webhook connection failed: {err}"))?;

    let status_code = response.status().as_u16();
    let limited = Limited::new(response.into_body(), MAX_WEBHOOK_RESPONSE_BYTES);
    let collected = tokio::time::timeout(WEBHOOK_REQUEST_TIMEOUT, limited.collect())
        .await
        .map_err(|_| String::from("webhook response body timed out"))?
        .map_err(|_| String::from("webhook response body exceeded 16 KiB limit"))?;

    verify_webhook_response(prepared.resolved_format, status_code, &collected.to_bytes())
}
