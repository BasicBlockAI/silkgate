//! Adversarial security regression E2E tests for Multi-Site Virtual Hosting:
//! 1. `ForwardAuth` `X-Forwarded-Host` / `Forwarded` / `X-Original-Host` spoofing, conflict,
//!    duplicate-header, and missing-host fail-closed defenses across Nginx, Caddy, and Traefik dialects.
//! 2. Hostless Live Inspector planting defense (`POST /api/routes/allowlist` rejects missing `host`
//!    whenever `[[sites]]` or host-scoped `[[routes]]` are active).
//! 3. Untrusted external peer `X-Forwarded-Host` spoofing resistance & cross-subdomain `cookie_domain`
//!    isolation with per-domain `require_dynamic_sig` enforcement.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    AdminConfigPatch, ConfigStore, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule,
    SilkGateConfig, SiteConfig,
};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) Chrome/136.0.0.0 Safari/537.36";
const MODERN_AE: &str = "gzip, deflate, br, zstd";

async fn send_raw_http1(
    addr: SocketAddr,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> TestResult<(StatusCode, HeaderMap, String)> {
    let tcp = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(uri);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let res = sender.send_request(builder.body(Full::new(body))?).await?;
    let status = res.status();
    let res_headers = res.headers().clone();
    let data = res.into_body().collect().await?.to_bytes();
    Ok((
        status,
        res_headers,
        String::from_utf8_lossy(&data).into_owned(),
    ))
}

async fn spawn_echo_origin(
    tag: &'static str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                            let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("-");
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("{tag}:{host}:{}", req.uri().path())))))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn forward_auth_blocks_spoofed_forwarded_host_downgrades_across_nginx_caddy_and_traefik()
-> TestResult {
    let master = MasterSecret::from_bytes([0x5A; 32]);
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    fp_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(MODERN_AE));
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let session_id = 0x1122_3344_5566_7788;
    let pass_cookie = format!(
        "__sg_pass={}",
        mint_pass_cookie(&master, now_secs, 3600, session_id, fp.proto_hash)
    );

    let mut cfg = SilkGateConfig::default_local();
    // `bank.example.test/api/*` enforces dynamic `X-Silkgate-Sig`, while generic `/*` only requires a Silent cookie:
    cfg.routes = vec![
        RouteRule {
            host: Some(String::from("bank.example.test")),
            pattern: String::from("/api/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(5),
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    // 1. Minimal Nginx `auth_request` where Nginx sent `Host: bank.example.test` (or `Host: silkgate_backend`)
    //    and attacker smuggled `X-Forwarded-Host: public.example.test` -> MUST fail closed (`403`), NEVER `200 OK`:
    for subrequest_host in ["bank.example.test", "silkgate_backend"] {
        let (st, _, body) = send_raw_http1(
            addr,
            Method::GET,
            "/__silkgate/auth",
            &[
                ("host", subrequest_host),
                ("x-forwarded-host", "public.example.test"),
                ("x-original-uri", "/api/transfer"),
                ("x-original-method", "POST"),
                ("user-agent", CHROME_UA),
                ("accept-encoding", MODERN_AE),
                ("cookie", &pass_cookie),
            ],
            Bytes::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "spoofed XFH body={body}");
    }

    // 2. Attacker smuggles RFC 7239 `Forwarded: host=public.example.test` alongside `Host: bank.example.test` -> `403`:
    let (st_rfc, _, _) = send_raw_http1(
        addr,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "bank.example.test"),
            (
                "forwarded",
                "for=198.51.100.7;host=public.example.test;proto=https",
            ),
            ("x-original-uri", "/api/transfer"),
            ("x-original-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_rfc, StatusCode::FORBIDDEN);

    // 3. Caddy/Traefik `?dialect=caddy` missing `X-Forwarded-Host` (only internal `Host: 127.0.0.1:8080`) -> `403`:
    let (st_no_xfh, _, _) = send_raw_http1(
        addr,
        Method::GET,
        "/__silkgate/auth?dialect=caddy",
        &[
            ("host", "127.0.0.1:8080"),
            ("x-forwarded-uri", "/api/transfer"),
            ("x-forwarded-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_no_xfh, StatusCode::FORBIDDEN);

    // 4. Duplicate `X-Forwarded-Host` headers -> `403`:
    let (st_dup, _, _) = send_raw_http1(
        addr,
        Method::GET,
        "/__silkgate/auth?dialect=traefik",
        &[
            ("host", "127.0.0.1:8080"),
            ("x-forwarded-host", "bank.example.test"),
            ("x-forwarded-host", "public.example.test"),
            ("x-forwarded-uri", "/api/transfer"),
            ("x-forwarded-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_dup, StatusCode::FORBIDDEN);

    // 5. Authoritative `X-Original-Host: bank.example.test` enforces `require_dynamic_sig` (`401 + x-silkgate-sig-error: 1`
    //    when missing or forged), while `public.example.test` passes `200 OK` in `Enforce` mode with just the cookie:
    let forged_sig = "00".repeat(32);
    for maybe_forged in [None, Some(forged_sig.as_str())] {
        let mut req_headers = vec![
            ("host", "bank.example.test"),
            ("x-original-host", "bank.example.test"),
            ("x-forwarded-host", "bank.example.test"),
            ("x-original-uri", "/api/transfer"),
            ("x-original-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ];
        if let Some(sig) = maybe_forged {
            req_headers.push(("x-silkgate-sig", sig));
        }
        let (st_sig_err, res_hdrs, _) = send_raw_http1(
            addr,
            Method::GET,
            "/__silkgate/auth",
            &req_headers,
            Bytes::new(),
        )
        .await?;
        assert_eq!(st_sig_err, StatusCode::UNAUTHORIZED);
        assert_eq!(
            res_hdrs
                .get("x-silkgate-sig-error")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    let (st_public_ok, _, _) = send_raw_http1(
        addr,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "public.example.test"),
            ("x-original-host", "public.example.test"),
            ("x-forwarded-host", "public.example.test"),
            ("x-original-uri", "/api/transfer"),
            ("x-original-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_public_ok, StatusCode::OK);

    // 6. Hot-switching to `Observe` dry-run mode records `host = "bank.example.test"` with `observe_sig_403`:
    store.apply_admin_patch(&AdminConfigPatch {
        protection_mode: Some(ProtectionMode::Observe),
        ..AdminConfigPatch::default()
    })?;
    let (st_obs, _, _) = send_raw_http1(
        addr,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "bank.example.test"),
            ("x-original-host", "bank.example.test"),
            ("x-forwarded-host", "bank.example.test"),
            ("x-original-uri", "/api/transfer"),
            ("x-original-method", "POST"),
            ("user-agent", CHROME_UA),
            ("accept-encoding", MODERN_AE),
            ("cookie", &pass_cookie),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_obs, StatusCode::OK);
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|rec| rec.action == "observe_sig_403" && rec.host == "bank.example.test")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn hostless_allowlist_api_is_blocked_in_multi_domain_mode_and_untrusted_peer_xfh_is_ignored()
-> TestResult {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bank_origin = spawn_echo_origin("bank", shutdown_rx.clone()).await?;
    let blog_origin = spawn_echo_origin("blog", shutdown_rx.clone()).await?;

    let admin_token = "sg_adm_sec_regression_token_2026";
    let dir = std::env::temp_dir().join(format!("sg-sec-e2e-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cred_path = dir.join("admin.cred");
    let (admin_creds, _) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_slug = admin_creds.entry_path();

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{blog_origin}");
    cfg.admin.enabled = true;
    cfg.admin.auth_token = Some(String::from(admin_token));
    cfg.sites = vec![
        SiteConfig::new("bank.example.test", format!("http://{bank_origin}")),
        SiteConfig::new("blog.example.test", format!("http://{blog_origin}")),
    ];
    cfg.routes = vec![
        RouteRule::new("/public-blog", RouteGateLevel::Exempt).with_host("blog.example.test"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::new(ConfigStore::in_memory(cfg)?),
            MasterSecret::generate(),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );

    // Spawn trusted loopback listener (for Admin API) AND untrusted external public peer listener:
    let admin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let admin_addr = admin_listener.local_addr()?;
    let admin_runtime = Arc::clone(&runtime);
    let admin_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(admin_listener, None, admin_runtime, admin_shutdown).await;
    });

    let public_listener = TcpListener::bind("127.0.0.1:0").await?;
    let public_addr = public_listener.local_addr()?;
    let public_runtime = Arc::clone(&runtime);
    let mut public_shutdown = shutdown_rx;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = public_shutdown.changed() => break,
                Ok((stream, _)) = public_listener.accept() => {
                    let conn_rt = Arc::clone(&public_runtime);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 44123),
                            terminated_tls: false,
                        };
                        let svc = service_fn(move |req| handle_proxy_request(Arc::clone(&conn_rt), peer, None, req));
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    // 1. Untrusted public peer sends `Host: bank.example.test` + spoofed `X-Forwarded-Host: blog.example.test`
    //    requesting `/public-blog` -> `X-Forwarded-Host` is ignored, so `bank.example.test` stays gated (`403`):
    let (st_spoof, _, _) = send_raw_http1(
        public_addr,
        Method::GET,
        "/public-blog",
        &[
            ("host", "bank.example.test"),
            ("x-forwarded-host", "blog.example.test"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_spoof, StatusCode::FORBIDDEN);

    // 2. Attacker plants a hostless intercept (`Host: invalid@authority`), then Admin API rejects hostless
    //    `POST /api/routes/allowlist` (`{"pattern":"/vault/export"}`) with `400 Bad Request`:
    let (st_plant, _, _) = send_raw_http1(
        public_addr,
        Method::GET,
        "/vault/export",
        &[("host", "invalid@authority")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_plant, StatusCode::FORBIDDEN);

    let bearer = format!("Bearer {admin_token}");
    let (st_hostless_allow, _, err_body) = send_raw_http1(
        admin_addr,
        Method::POST,
        &format!("{admin_slug}/api/routes/allowlist"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"pattern":"/vault/export"}"#),
    )
    .await?;
    assert_eq!(st_hostless_allow, StatusCode::BAD_REQUEST);
    assert!(err_body.contains("requires an explicit `host`"));

    // Verify `bank.example.test/vault/export` remains protected (`403`):
    let (st_bank_still_gated, _, _) = send_raw_http1(
        public_addr,
        Method::GET,
        "/vault/export",
        &[("host", "bank.example.test")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_bank_still_gated, StatusCode::FORBIDDEN);

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
