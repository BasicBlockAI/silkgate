//! Optional plain-HTTP (`:80`) `HTTP-01` ACME challenge responder and open-redirect-safe
//! `http:// -> https://` (`308 Permanent Redirect`) listener supervisor.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use super::acme_manager::AcmeManager;
use super::handlers::header_str;
use super::reverse_proxy::{ProxyBody, full_body};
use super::sni_tls::ListenerTlsReloadHandle;
use crate::config::{ConfigStore, SilkGateConfig};
use crate::core::cookie::resolve_cookie_domain;
use crate::core::route_policy::{host_pattern_matches, normalize_request_host};

const MAX_REDIRECT_CONNS: usize = 1_024;
const REDIRECT_CONN_TIMEOUT: Duration = Duration::from_secs(10);

/// Responds to `GET/HEAD /.well-known/acme-challenge/<token>` when `acme` holds an active built-in
/// `HTTP-01` token, returning `None` otherwise so normal reverse-proxy forwarding (e.g. external Certbot) proceeds.
#[must_use]
pub(crate) fn try_handle_builtin_acme_http01(
    acme: &AcmeManager,
    method: &Method,
    path: &str,
) -> Option<Response<ProxyBody>> {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let token = path.strip_prefix("/.well-known/acme-challenge/")?;
    if token.contains('/') {
        return None;
    }
    let key_auth = acme.lookup_http01_token(token)?;
    let body_bytes = if *method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(key_auth)
    };
    Some(
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .body(full_body(body_bytes))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))),
    )
}

/// Supervises the optional plain-HTTP (`:80`) `HTTP-01` challenge & `308` HTTPS redirect listener,
/// dynamically binding/unbinding across hot reloads without interrupting the primary listener.
pub fn spawn_http_redirect_supervisor(
    store: Arc<ConfigStore>,
    acme: Arc<AcmeManager>,
    tls_listener: ListenerTlsReloadHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut active_bind: Option<SocketAddr> = None;
        let mut child_stop_tx: Option<watch::Sender<bool>> = None;
        let mut child_handle: Option<tokio::task::JoinHandle<()>> = None;

        loop {
            let desired = store.load().resolve_http_redirect_bind();
            let desired_addr = desired.map(|(addr, _)| addr);
            if desired_addr != active_bind {
                if let Some(stop_tx) = child_stop_tx.take() {
                    let _ = stop_tx.send(true);
                }
                if let Some(handle) = child_handle.take() {
                    let _ = handle.await;
                }
                active_bind = None;
                acme.set_http_redirect_status(None);

                if let Some((bind_addr, is_explicit)) = desired {
                    match TcpListener::bind(bind_addr).await {
                        Ok(listener) => {
                            let actual_addr = listener.local_addr().unwrap_or(bind_addr);
                            active_bind = Some(bind_addr);
                            acme.set_http_redirect_status(Some(actual_addr.to_string()));
                            acme.trigger_immediate_retry();
                            let (stop_tx, stop_rx) = watch::channel(false);
                            child_stop_tx = Some(stop_tx);
                            child_handle = Some(tokio::spawn(run_redirect_accept_loop(
                                listener,
                                Arc::clone(&store),
                                Arc::clone(&acme),
                                tls_listener.clone(),
                                stop_rx,
                            )));
                        }
                        Err(err) => {
                            if is_explicit {
                                eprintln!(
                                    "warning: failed to bind `tls.http_redirect_bind` (`{bind_addr}`): {err} (falling back to TLS-ALPN-01 on HTTPS port)"
                                );
                            }
                        }
                    }
                }
            }

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }

        if let Some(stop_tx) = child_stop_tx.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(handle) = child_handle.take() {
            let _ = handle.await;
        }
        acme.set_http_redirect_status(None);
    })
}

async fn run_redirect_accept_loop(
    listener: TcpListener,
    store: Arc<ConfigStore>,
    acme: Arc<AcmeManager>,
    tls_listener: ListenerTlsReloadHandle,
    mut stop_rx: watch::Receiver<bool>,
) {
    let limiter = Arc::new(Semaphore::new(MAX_REDIRECT_CONNS));
    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_store = Arc::clone(&store);
                let conn_acme = Arc::clone(&acme);
                let conn_tls = tls_listener.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let service = service_fn(move |req: Request<Incoming>| {
                        let req_cfg = conn_store.load();
                        let resp = handle_http_redirect_request(&req_cfg, &conn_acme, &conn_tls, &req);
                        std::future::ready(Ok::<_, Infallible>(resp))
                    });
                    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(REDIRECT_CONN_TIMEOUT);
                    let _ = tokio::time::timeout(
                        REDIRECT_CONN_TIMEOUT,
                        builder.serve_connection(TokioIo::new(stream), service),
                    )
                    .await;
                });
            }
        }
    }
}

fn handle_http_redirect_request(
    config: &SilkGateConfig,
    acme: &AcmeManager,
    tls_listener: &ListenerTlsReloadHandle,
    req: &Request<Incoming>,
) -> Response<ProxyBody> {
    if let Some(challenge_resp) =
        try_handle_builtin_acme_http01(acme, req.method(), req.uri().path())
    {
        return challenge_resp;
    }

    let raw_host = header_str(req.headers(), header::HOST.as_str())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str));
    let Some(canonical_host) = raw_host.and_then(normalize_request_host) else {
        return misdirected_redirect_response();
    };
    if !is_authorized_redirect_host(config, tls_listener, &canonical_host) {
        return misdirected_redirect_response();
    }

    let https_port_suffix = config
        .server
        .bind
        .trim()
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 443)
        .map_or_else(String::new, |addr| format!(":{}", addr.port()));
    let formatted_host = if canonical_host.contains(':') {
        format!("[{canonical_host}]")
    } else {
        canonical_host.into_owned()
    };
    let raw_pq = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let safe_pq = if raw_pq.starts_with('/') && !raw_pq.starts_with("//") {
        raw_pq
    } else {
        "/"
    };
    let target_location = format!("https://{formatted_host}{https_port_suffix}{safe_pq}");

    let mut resp = Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
    if let Ok(loc_header) = HeaderValue::from_str(&target_location) {
        resp.headers_mut().insert(header::LOCATION, loc_header);
    }
    resp
}

fn is_authorized_redirect_host(
    config: &SilkGateConfig,
    tls_listener: &ListenerTlsReloadHandle,
    canonical_host: &str,
) -> bool {
    if config
        .tls
        .acme_domains
        .iter()
        .any(|dom| dom.eq_ignore_ascii_case(canonical_host))
    {
        return true;
    }
    if config
        .sites
        .iter()
        .any(|site| host_pattern_matches(site.host.trim(), canonical_host))
    {
        return true;
    }
    if resolve_cookie_domain(
        config.security.cookie_domain.as_deref(),
        Some(canonical_host),
    )
    .is_some()
    {
        return true;
    }
    tls_listener.active_cert_covers_host(canonical_host)
}

fn misdirected_redirect_response() -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::MISDIRECTED_REQUEST)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from_static(
            br#"{"error":"silkgate_unconfigured_host"}"#,
        )))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}
