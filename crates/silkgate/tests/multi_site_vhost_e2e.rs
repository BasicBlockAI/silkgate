//! End-to-end verification of multi-domain virtual hosting (`[[sites]]` and `[[routes]].host`)
//! across chained HTTP reverse proxy topologies, `ForwardAuth` sidecar dialects (`nginx`, `traefik`,
//! `caddy`), Live Inspector `host` telemetry, and Web Admin comment-preserving TOML persistence.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig, SiteConfig,
};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-vhost-{label}-{}-{nanos}", std::process::id()))
}

async fn spawn_tagged_origin(
    label: &'static str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                            let host = req
                                .headers()
                                .get(header::HOST)
                                .and_then(|val| val.to_str().ok())
                                .unwrap_or("-");
                            let payload = format!("{label}|host={host}|path={}", req.uri().path());
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(payload))))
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

async fn send_http1_request(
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
    for &(name, val) in headers {
        builder = builder.header(name, val);
    }
    let res = sender.send_request(builder.body(Full::new(body))?).await?;
    let status = res.status();
    let res_headers = res.headers().clone();
    let bytes = res.into_body().collect().await?.to_bytes();
    Ok((
        status,
        res_headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

#[tokio::test]
async fn chained_reverse_proxy_dispatches_exact_wildcard_and_fallback_sites_with_isolated_quotas()
-> TestResult {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let default_origin = spawn_tagged_origin("default", shutdown_rx.clone()).await?;
    let blog_origin = spawn_tagged_origin("blog", shutdown_rx.clone()).await?;
    let chat_origin = spawn_tagged_origin("chat", shutdown_rx.clone()).await?;
    let wild_origin = spawn_tagged_origin("wildcard", shutdown_rx.clone()).await?;

    let master = MasterSecret::from_bytes([0x41; 32]);
    let mut client_headers = HeaderMap::new();
    client_headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("Mozilla/5.0 Chrome/136.0"),
    );
    client_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, br, zstd"),
    );
    let fp = extract_protocol_fingerprint(None, false, &client_headers, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_cookie = format!(
        "__sg_pass={}",
        mint_pass_cookie(&master, now_unix, 14_400, 0xABCD_1234, fp.proto_hash)
    );

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{default_origin}");
    config.security.cookie_domain = Some(String::from("example.test"));
    // Place wildcard BEFORE exact `api.sub.example.test` to verify exact-over-wildcard site precedence:
    config.sites = vec![
        SiteConfig::new("*.sub.example.test", format!("http://{wild_origin}")),
        SiteConfig {
            host: String::from("api.sub.example.test"),
            target: format!("http://{blog_origin}"),
            preserve_host: Some(false),
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
        SiteConfig {
            host: String::from("chat.example.test"),
            target: format!("http://{chat_origin}"),
            preserve_host: None,
            target_host: Some(String::from("chat.internal:9000")),
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
    ];
    config.routes = vec![
        RouteRule::new("/api/webhook", RouteGateLevel::Exempt).with_host("chat.example.test"),
        RouteRule {
            host: Some(String::from("chat.example.test")),
            pattern: String::from("/api/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(2),
            require_dynamic_sig: false,
        },
        RouteRule::new("/public/*", RouteGateLevel::Exempt).with_host("*.sub.example.test"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await?;
    let gw_addr = gw_listener.local_addr()?;
    let gw_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(gw_listener, None, runtime, gw_shutdown).await;
    });

    // 1. Host-scoped webhook exemption passes on `chat.example.test` with `target_host`, but stays gated on other domains:
    let (status_ok, _, body_ok) = send_http1_request(
        gw_addr,
        Method::POST,
        "/api/webhook",
        &[("host", "chat.example.test")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(status_ok, StatusCode::OK);
    assert_eq!(body_ok, "chat|host=chat.internal:9000|path=/api/webhook");

    let (status_other, _, _) = send_http1_request(
        gw_addr,
        Method::POST,
        "/api/webhook",
        &[("host", "other.example.test")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(status_other, StatusCode::FORBIDDEN);

    // 2. Wildcard host exemption passes unauthenticated on `docs.sub.example.test`:
    let (status_wild, _, body_wild) = send_http1_request(
        gw_addr,
        Method::GET,
        "/public/guide",
        &[("host", "docs.sub.example.test")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(status_wild, StatusCode::OK);
    assert_eq!(
        body_wild,
        "wildcard|host=docs.sub.example.test|path=/public/guide"
    );

    // 3. Per-domain `session_rpm = 2` limits `chat.example.test/api/*` while leaving `api.sub.example.test/api/*` unaffected:
    let authed_headers = |host: &'static str| -> Vec<(&'static str, &str)> {
        vec![
            ("host", host),
            ("user-agent", "Mozilla/5.0 Chrome/136.0"),
            ("accept-encoding", "gzip, br, zstd"),
            ("cookie", pass_cookie.as_str()),
        ]
    };
    for _ in 0..2 {
        let (st, _, b) = send_http1_request(
            gw_addr,
            Method::GET,
            "/api/ask",
            &authed_headers("chat.example.test"),
            Bytes::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert!(b.starts_with("chat|"));
    }
    let (st_limited, _, _) = send_http1_request(
        gw_addr,
        Method::GET,
        "/api/ask",
        &authed_headers("chat.example.test"),
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_limited, StatusCode::TOO_MANY_REQUESTS);

    // Exact `api.sub.example.test` beats `*.sub.example.test`, applies `preserve_host = false`, and has its own quota:
    let (st_exact, _, body_exact) = send_http1_request(
        gw_addr,
        Method::GET,
        "/api/ask",
        &authed_headers("api.sub.example.test"),
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_exact, StatusCode::OK);
    assert_eq!(body_exact, format!("blog|host={blog_origin}|path=/api/ask"));

    // Unmatched domain falls back cleanly to `[server].target`:
    let (st_fallback, _, body_fallback) = send_http1_request(
        gw_addr,
        Method::GET,
        "/home",
        &authed_headers("unmatched.example.test"),
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_fallback, StatusCode::OK);
    assert_eq!(
        body_fallback,
        "default|host=unmatched.example.test|path=/home"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn forward_auth_and_admin_api_isolate_hosts_record_telemetry_and_preserve_sites_toml()
-> TestResult {
    let dir = unique_temp_dir("fauth-admin");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    let secret_path = dir.join("master.key");
    let cred_path = dir.join("admin.cred");
    let admin_token = "sg_adm_vhost_test_bearer_token_2026";

    let initial_toml = format!(
        "\
# Keep multi-site comments intact
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[admin]
enabled = true
credentials_file = \"{}\"
auth_token = \"{admin_token}\"

[security]
protection_mode = \"enforce\"
master_secret_file = \"{}\"

[[sites]]
host = \"chat.example.test\"
target = \"http://127.0.0.1:8000\"

[[routes]]
host = \"chat.example.test\"
pattern = \"/api/public\"
level = \"exempt\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
        cred_path.display(),
        secret_path.display(),
    );
    fs::write(&cfg_path, &initial_toml)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let master = MasterSecret::load_or_create(&secret_path)?;
    let (admin_creds, _) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_slug = admin_creds.entry_path();
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(admin_creds),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    // 1. Nginx `ForwardAuth` subrequest honors `host = "chat.example.test"` vs `blog.example.test`:
    let (st_chat_pub, _, _) = send_http1_request(
        addr,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "chat.example.test"),
            ("x-original-uri", "/api/public"),
            ("x-original-method", "GET"),
            ("x-forwarded-for", "198.51.100.25"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_chat_pub, StatusCode::OK);

    let (st_blog_gated, _, _) = send_http1_request(
        addr,
        Method::GET,
        "/__silkgate/auth?dialect=traefik",
        &[
            ("x-forwarded-host", "blog.example.test"),
            ("x-forwarded-uri", "/api/public"),
            ("x-forwarded-method", "GET"),
            ("x-forwarded-for", "198.51.100.26"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_blog_gated, StatusCode::FORBIDDEN);

    // 2. Live Inspector `/api/intercepts` records `host = "blog.example.test"`, and `GET /api/config` exposes `sites`:
    let bearer = format!("Bearer {admin_token}");
    let (st_int, _, int_body) = send_http1_request(
        addr,
        Method::GET,
        &format!("{admin_slug}/api/intercepts"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_int, StatusCode::OK);
    assert!(int_body.contains("\"host\":\"blog.example.test\""));

    let (st_cfg, _, cfg_body) = send_http1_request(
        addr,
        Method::GET,
        &format!("{admin_slug}/api/config"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_cfg, StatusCode::OK);
    assert!(cfg_body.contains("\"host\":\"chat.example.test\""));
    assert!(cfg_body.contains("\"target\":\"http://127.0.0.1:8000\""));

    // 3. Host-scoped 1-click allowlist (`POST /api/routes/allowlist`) exempts only `blog.example.test/hook/pay`
    //    while preserving `[[sites]]` and manual TOML comments on disk:
    let (st_allow, _, _) = send_http1_request(
        addr,
        Method::POST,
        &format!("{admin_slug}/api/routes/allowlist"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"pattern":"/hook/pay","host":"blog.example.test"}"#),
    )
    .await?;
    assert_eq!(st_allow, StatusCode::OK);

    let (st_blog_hook, _, _) = send_http1_request(
        addr,
        Method::GET,
        "/__silkgate/auth?dialect=caddy",
        &[
            ("x-forwarded-host", "blog.example.test"),
            ("x-forwarded-uri", "/hook/pay"),
            ("x-forwarded-method", "POST"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_blog_hook, StatusCode::OK);

    let (st_other_hook, _, _) = send_http1_request(
        addr,
        Method::GET,
        "/__silkgate/auth?dialect=caddy",
        &[
            ("x-forwarded-host", "other.example.test"),
            ("x-forwarded-uri", "/hook/pay"),
            ("x-forwarded-method", "POST"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_other_hook, StatusCode::FORBIDDEN);

    let saved_toml = fs::read_to_string(&cfg_path)?;
    assert!(saved_toml.contains("# Keep multi-site comments intact"));
    assert!(saved_toml.contains("[[sites]]"));
    assert!(saved_toml.contains("target = \"http://127.0.0.1:8000\""));
    assert!(saved_toml.contains("host = \"blog.example.test\""));

    // 4. Unauthenticated `PUT /api/config` is strictly rejected (`401 Unauthorized`), while an
    //    authenticated admin CAN hot-add a new `[[sites]]` backend over `PUT /api/config` in `0ms`
    //    without restarting or sending `SIGHUP`:
    let (st_unauth, _, _) = send_http1_request(
        addr,
        Method::PUT,
        &format!("{admin_slug}/api/config"),
        &[
            ("host", "127.0.0.1"),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(
            br#"{"sites":[{"host":"shop.example.test","target":"http://127.0.0.1:9999"}]}"#,
        ),
    )
    .await?;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let shop_origin = spawn_tagged_origin("shop", shutdown_tx.subscribe()).await?;
    let patch_body = serde_json::json!({
        "sites": [
            { "host": "chat.example.test", "target": "http://127.0.0.1:8000" },
            { "host": "shop.example.test", "target": format!("http://{shop_origin}") }
        ],
        "routes": [
            { "host": "shop.example.test", "pattern": "/open", "level": "exempt" },
            { "host": "blog.example.test", "pattern": "/hook/pay", "level": "exempt" },
            { "host": "chat.example.test", "pattern": "/api/public", "level": "exempt" },
            { "pattern": "/*", "level": "silent" }
        ]
    })
    .to_string();
    let (st_add_site, _, _) = send_http1_request(
        addr,
        Method::PUT,
        &format!("{admin_slug}/api/config"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from(patch_body),
    )
    .await?;
    assert_eq!(st_add_site, StatusCode::OK);

    let (st_shop_live, _, shop_body) = send_http1_request(
        addr,
        Method::GET,
        "/open",
        &[("host", "shop.example.test")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(st_shop_live, StatusCode::OK);
    assert_eq!(shop_body, "shop|host=shop.example.test|path=/open");

    // Startup socket binding (`server.bind`) still requires a restart:
    let latest_toml = fs::read_to_string(&cfg_path)?;
    let mutated_bind = latest_toml.replace("127.0.0.1:8080", "0.0.0.0:8088");
    let raw_payload = serde_json::json!({ "toml": mutated_bind }).to_string();
    let (st_bind, _, bind_err) = send_http1_request(
        addr,
        Method::PUT,
        &format!("{admin_slug}/api/config/toml"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from(raw_payload),
    )
    .await?;
    assert_eq!(st_bind, StatusCode::BAD_REQUEST);
    assert!(bind_err.contains("`server.bind` is a startup listener"));

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
