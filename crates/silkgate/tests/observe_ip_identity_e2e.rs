//! End-to-end tests for opt-in `Observe` (dry-run) mode, `O(log N)` `allow_ips` / `deny_ips`
//! access control (+ 1-click `/api/security/ip-rule`), and anti-spoofing `expose_identity_headers`.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::config::{
    AdminConfigPatch, ConfigStore, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule,
    SilkGateConfig, parse_flexible_ip_net,
};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::geoip::GeoIpResolver;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn spawn_identity_echo_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async move {
                            let read_header = |name: &str| {
                                request
                                    .headers()
                                    .get(name)
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or("")
                            };
                            let response_text = format!(
                                "class={}|sess={}|cc={}|asn={}|dc={}|path={}",
                                read_header("x-silkgate-traffic-class"),
                                read_header("x-silkgate-session"),
                                read_header("x-silkgate-country"),
                                read_header("x-silkgate-asn"),
                                read_header("x-silkgate-datacenter"),
                                request.uri().path()
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                response_text,
                            ))))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

fn spawn_peer_simulated_proxy(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    peer_ip: Ipv4Addr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    let runtime_clone = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(peer_ip), 44100),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |request| {
                            handle_proxy_request(Arc::clone(&runtime_clone), peer, None, request)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn observe_mode_logs_would_be_intercepts_without_blocking_and_hot_switches_to_enforce()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_identity_echo_origin(origin_listener, shutdown_rx.clone());

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.security.protection_mode = ProtectionMode::Observe;
    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x41; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_peer_simulated_proxy(
        proxy_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(198, 51, 100, 25),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. In `Observe` mode, unverified browser HTML navigation, unverified webhook POST, and `GPTBot`
    //    ALL reach the upstream origin (`200 OK`) while logging `observe_*` actions in `recent_intercepts`!
    let html_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/dashboard"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(html_res.status(), StatusCode::OK);

    let webhook_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/callbacks/alipay"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(webhook_res.status(), StatusCode::OK);

    let bot_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bot_res.status(), StatusCode::OK);

    // `ForwardAuth` subrequest in `Observe` mode MUST also return `200 OK` so Nginx forwards cleanly:
    let fwd_auth_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header("x-original-uri", "/dashboard")
                .header("x-original-method", "GET")
                .header(header::ACCEPT, "text/html")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(fwd_auth_res.status(), StatusCode::OK);

    let observed_actions: Vec<String> = metrics
        .recent_intercepts()
        .into_iter()
        .map(|rec| rec.action)
        .collect();
    assert!(observed_actions.iter().any(|a| a == "observe_silent"));
    assert!(observed_actions.iter().any(|a| a == "observe_api_403"));
    assert!(observed_actions.iter().any(|a| a == "observe_deny_403"));

    // 2. Operator 1-click allowlists `/callbacks/alipay` and hot-switches to `Enforce` mode:
    store.prepend_exempt_route("/callbacks/alipay")?;
    store.apply_admin_patch(&AdminConfigPatch {
        protection_mode: Some(ProtectionMode::Enforce),
        ..AdminConfigPatch::default()
    })?;

    let webhook_after = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/callbacks/alipay"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(webhook_after.status(), StatusCode::OK);

    let bot_after = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bot_after.status(), StatusCode::FORBIDDEN);

    let api_after = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/unallowlisted"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(api_after.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        api_after
            .headers()
            .get("x-silkgate-mitigated")
            .and_then(|v| v.to_str().ok()),
        Some("challenge")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn ip_allowlist_and_denylist_enforce_in_o_log_n_and_admin_ip_rule_api_works() -> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_identity_echo_origin(origin_listener, shutdown_rx.clone());

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.admin.auth_token = Some(String::from("sg_ip_rule_test_admin_token_2026"));
    config.security.allow_ips = vec![parse_flexible_ip_net("203.0.113.10")?];
    config.security.deny_ips = vec![parse_flexible_ip_net("198.51.100.0/24")?];
    config.routes = vec![
        RouteRule::new("/api/webhook/*", RouteGateLevel::Exempt),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x53; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));
    let entry_path = runtime.admin_creds.entry_path();

    let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let probe_proxy_addr = probe_listener.local_addr()?;
    spawn_peer_simulated_proxy(
        probe_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(203, 0, 113, 10),
        shutdown_rx.clone(),
    );

    let blocked_listener = TcpListener::bind("127.0.0.1:0").await?;
    let blocked_proxy_addr = blocked_listener.local_addr()?;
    spawn_peer_simulated_proxy(
        blocked_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(198, 51, 100, 77),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let admin_base = format!("http://{probe_proxy_addr}{entry_path}");
    let bearer = "Bearer sg_ip_rule_test_admin_token_2026";

    // 1. Allowlisted `Uptime Kuma` IP `203.0.113.10` passes protected `/` without WASM or cookie:
    let kuma_res = client
        .request(
            Request::builder()
                .uri(format!("http://{probe_proxy_addr}/"))
                .header(header::USER_AGENT, "Uptime-Kuma/1.23")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(kuma_res.status(), StatusCode::OK);

    // 2. Denied subnet IP `198.51.100.77` is blocked with `403` EVEN on an `Exempt` webhook route
    //    AND EVEN when attempting to reach the secret same-port Web Admin sub-path (`/<slug>/`):
    let denied_res = client
        .request(
            Request::builder()
                .uri(format!("http://{blocked_proxy_addr}/api/webhook/ping"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(denied_res.status(), StatusCode::FORBIDDEN);

    let denied_admin_res = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://{blocked_proxy_addr}{entry_path}/api/auth/session"
                ))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(denied_admin_res.status(), StatusCode::FORBIDDEN);

    // 3. Negative Admin API check: attempting to block loopback `127.0.0.1` via `/api/security/ip-rule` -> 400!
    let bad_admin = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{admin_base}/api/security/ip-rule"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"ip":"127.0.0.1","mode":"deny"}"#,
                )))?,
        )
        .await?;
    assert_eq!(bad_admin.status(), StatusCode::BAD_REQUEST);

    // 4. Positive Admin API 1-click IP allow override (`198.51.100.77` -> `allow` takes precedence over `/24` deny!):
    let allow_admin = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{admin_base}/api/security/ip-rule"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"ip":"198.51.100.77","mode":"allow"}"#,
                )))?,
        )
        .await?;
    assert_eq!(allow_admin.status(), StatusCode::OK);

    let unblocked_res = client
        .request(
            Request::builder()
                .uri(format!("http://{blocked_proxy_addr}/"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unblocked_res.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    Ok(())
}

/// Builds a compact 1-node `MaxMind` DB v2 image mapping `>= 128.0.0.0` (`0x80/1`, covering `203.0.113.55`)
/// to `AS24940` (`Hetzner Online GmbH`) and `country_code = "DE"`.
fn build_single_node_hetzner_de_mmdb() -> Vec<u8> {
    let push_string = |output: &mut Vec<u8>, value: &str| {
        let length = value.len();
        if length < 29 {
            output.push(0x40 | u8::try_from(length).unwrap_or(0));
        } else {
            output.push(0x40 | 0x1d);
            output.push(u8::try_from(length.saturating_sub(29)).unwrap_or(0));
        }
        output.extend_from_slice(value.as_bytes());
    };

    let mut record_data = Vec::new();
    record_data.push(0xe3); // Map with 3 keys
    push_string(&mut record_data, "autonomous_system_number");
    record_data.extend_from_slice(&[0xc2, 0x61, 0x6c]); // 24940 (`0x616c`)
    push_string(&mut record_data, "autonomous_system_organization");
    push_string(&mut record_data, "Hetzner Online GmbH");
    push_string(&mut record_data, "country_code");
    push_string(&mut record_data, "DE");

    let mut mmdb_image = Vec::new();
    // 1 node (`24-bit` records): left (`< 128.0.0.0`) -> not-found `1`, right (`>= 128.0.0.0`) -> data `1 + 16 + 0 = 17`
    mmdb_image.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x11]);
    mmdb_image.extend_from_slice(&[0_u8; 16]);
    mmdb_image.extend_from_slice(&record_data);
    mmdb_image.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    mmdb_image.push(0xe9); // Metadata map (9 keys)
    push_string(&mut mmdb_image, "binary_format_major_version");
    mmdb_image.extend_from_slice(&[0xa1, 2]);
    push_string(&mut mmdb_image, "binary_format_minor_version");
    mmdb_image.push(0xa0);
    push_string(&mut mmdb_image, "build_epoch");
    mmdb_image.extend_from_slice(&[0x04, 2, 0x68, 0x00, 0x00, 0x00]);
    push_string(&mut mmdb_image, "database_type");
    push_string(&mut mmdb_image, "GeoLite2-ASN");
    push_string(&mut mmdb_image, "description");
    mmdb_image.push(0xe1);
    push_string(&mut mmdb_image, "en");
    push_string(&mut mmdb_image, "SilkGate Synthetic Test MMDB");
    push_string(&mut mmdb_image, "ip_version");
    mmdb_image.extend_from_slice(&[0xa1, 4]);
    push_string(&mut mmdb_image, "languages");
    mmdb_image.extend_from_slice(&[0x01, 4]);
    push_string(&mut mmdb_image, "en");
    push_string(&mut mmdb_image, "node_count");
    mmdb_image.extend_from_slice(&[0xc1, 1]);
    push_string(&mut mmdb_image, "record_size");
    mmdb_image.extend_from_slice(&[0xa1, 24]);
    mmdb_image
}

#[tokio::test]
async fn opt_in_expose_identity_headers_strips_spoofing_and_stamps_verified_geoip_and_session()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_identity_echo_origin(origin_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x77; 32]);
    let mut fingerprint_headers = HeaderMap::new();
    fingerprint_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    let fingerprint = extract_protocol_fingerprint(None, false, &fingerprint_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let cookie_token = mint_pass_cookie(
        &master,
        now_unix,
        14_400,
        0x0123_4567_89ab_cdef,
        fingerprint.proto_hash,
    );
    let cookie_header = format!("__sg_pass={cookie_token}");

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.server.expose_identity_headers = false;
    let store = Arc::new(ConfigStore::in_memory(config)?);
    let geoip = Arc::new(GeoIpResolver::from_mmdb_bytes(
        Some(build_single_node_hetzner_de_mmdb()),
        None,
    )?);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_geoip(geoip),
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_peer_simulated_proxy(
        proxy_listener,
        runtime,
        Ipv4Addr::new(203, 0, 113, 55),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let send_spoofed_req = || async {
        let res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/whoami"))
                    .header(header::USER_AGENT, CHROME_UA)
                    .header(header::COOKIE, &cookie_header)
                    .header("x-silkgate-traffic-class", "verified_seo")
                    .header("x-silkgate-session", "spoofed-session")
                    .header("x-silkgate-country", "US")
                    .header("x-silkgate-asn", "99999")
                    .header("x-silkgate-datacenter", "0")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        let text = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
        Ok::<String, Box<dyn Error + Send + Sync>>(text)
    };

    // 1. Default `expose_identity_headers = false`: ALL client-spoofed `X-Silkgate-*` headers MUST be purged!
    assert_eq!(
        send_spoofed_req().await?,
        "class=|sess=|cc=|asn=|dc=|path=/whoami"
    );

    // 2. Hot-enable `expose_identity_headers = true`: client-spoofed values are purged and replaced by
    //    authoritative `human` class, 16-char hex session ID, `DE` country, `24940` ASN, and datacenter=`1`!
    store.apply_admin_patch(&AdminConfigPatch {
        expose_identity_headers: Some(true),
        ..AdminConfigPatch::default()
    })?;
    assert_eq!(
        send_spoofed_req().await?,
        "class=human|sess=0123456789abcdef|cc=DE|asn=24940|dc=1|path=/whoami"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn explicit_routes_override_static_extensions_and_rss_is_not_hardcoded_backdoor() -> TestResult
{
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    spawn_identity_echo_origin(origin_listener, shutdown_rx.clone());

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.routes = vec![
        RouteRule::new("/vip-assets/*", RouteGateLevel::Checkbox),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x66; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_peer_simulated_proxy(proxy_listener, runtime, Ipv4Addr::LOCALHOST, shutdown_rx);

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. No hardcoded `/rss.xml` or `/sitemap.xml` backdoor for `GPTBot`, while verified `OAI-SearchBot` reads `/sitemap.xml`:
    for protected_feed_path in ["/rss.xml", "/sitemap.xml"] {
        let gptbot_res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}{protected_feed_path}"))
                    .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                    .header("x-forwarded-for", "198.51.100.88")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(gptbot_res.status(), StatusCode::FORBIDDEN);
    }

    let verified_oai_sitemap = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/sitemap.xml"))
                .header(header::USER_AGENT, "OAI-SearchBot/1.0")
                .header("x-forwarded-for", "20.42.10.177")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(verified_oai_sitemap.status(), StatusCode::OK);

    // 2. Catch-all `/*` exempts `.webmanifest` & `.png`, whereas explicit `/vip-assets/*` overrides static extensions:
    for public_static in ["/site.webmanifest", "/public/logo.png", "/robots.txt"] {
        let static_res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}{public_static}"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(static_res.status(), StatusCode::OK);
    }

    let protected_vip_png = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/vip-assets/secret.png"))
                .header(header::ACCEPT, "image/png")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(protected_vip_png.status(), StatusCode::FORBIDDEN);

    // 3. Once the operator explicitly allowlists `/rss.xml` in `[[routes]]`, RSS readers pass cleanly:
    store.prepend_exempt_route("/rss.xml")?;
    let rss_reader_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/rss.xml"))
                .header(header::USER_AGENT, "NetNewsWire/6.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(rss_reader_res.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    Ok(())
}
