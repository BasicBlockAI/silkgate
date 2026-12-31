//! End-to-end integration tests for `[geoip]` ISO country & regional policies:
//! - Regional target scoping (`target_countries` + `non_target_action = "escalate" | "deny"`),
//! - Polymorphic WASM Silent vs. Checkbox challenge verification & roaming `Silent -> Checkbox` step-up preserving `session_id`,
//! - Verified SEO crawler (`Googlebot` from `US`) preservation under regional `"escalate"`,
//! - Specific `escalate_countries` overriding `non_target_action = "deny"`,
//! - Exemption priority (`X-Silkgate-Bypass`, `allow_ips`, `[[routes]] level = "exempt"`, ACME HTTP-01, same-port Web Admin),
//! - `ForwardAuth` (`/__silkgate/auth`), static-asset geo-fencing, `Observe` mode preview, and `POST /api/geoip/country-rule`.

mod common;

use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use common::mmdb_country::{
    VerifyResponseJson, build_ipv4_slash8_country_mmdb, extract_pass_cookie, parse_boot,
    seal_boot_proof, spawn_echo_origin,
};
use http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use silkgate::config::{ConfigStore, MasterSecret};
use silkgate::core::cookie::{CookieVerdict, CookieVerifyParams, verify_pass_cookie};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::GateLevel;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/135.0.0.0";
const ACCEPT_ENC: &str = "gzip, deflate, br, zstd";
const ADMIN_TOKEN: &str = "sg_country_e2e_admin_token_2026";
const BYPASS_TOKEN: &str = "sg_byp_country_e2e_trusted_monitor_2026";

async fn fetch_html_boot(
    client: &Client<HttpConnector, Full<Bytes>>,
    proxy_addr: std::net::SocketAddr,
    xff: &str,
) -> Result<common::mmdb_country::BootPayload, Box<dyn Error + Send + Sync>> {
    let res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header("x-forwarded-for", xff)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let body = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
    parse_boot(&body)
}

async fn fetch_html_boot_level(
    client: &Client<HttpConnector, Full<Bytes>>,
    proxy_addr: std::net::SocketAddr,
    xff: &str,
) -> Result<u8, Box<dyn Error + Send + Sync>> {
    Ok(fetch_html_boot(client, proxy_addr, xff).await?.level)
}

#[tokio::test]
async fn regional_step_up_preserves_target_silent_pass_seo_crawlers_and_roaming_session_id()
-> TestResult {
    let dir = common::TempTestDir::new("country-regional-step-up")?;
    let country_path = dir.join("silkgate-country.mmdb");
    // 203.x -> CN, 8.x -> US, 66.x -> US (Googlebot CIDR), 5.x -> DE, 101.x -> SG, 45.x -> ZZ (pseudo unknown)
    fs::write(
        &country_path,
        build_ipv4_slash8_country_mmdb(&[
            (203, "CN"),
            (8, "US"),
            (66, "US"),
            (5, "DE"),
            (101, "SG"),
            (45, "ZZ"),
        ]),
    )?;

    let (origin_addr, origin_shutdown) = spawn_echo_origin().await?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "\
[server]
bind = \"127.0.0.1:0\"
target = \"http://{origin_addr}\"
trusted_proxies = [\"127.0.0.1/32\"]

[admin]
auth_token = \"{ADMIN_TOKEN}\"

[security]
bypass_token = \"{BYPASS_TOKEN}\"
allow_ips = [\"5.9.99.99/32\"]

[bots]
seo_engines = \"allow\"
verified_bot_cidrs = [\"66.249.66.0/24\"]

[geoip]
country_db_file = \"{}\"
escalate_datacenter_asn = false
target_countries = [\"CN\"]
non_target_action = \"escalate\"

[[routes]]
pattern = \"/api/webhook/*\"
level = \"exempt\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
            country_path.display()
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let master_bytes = [0x6A_u8; 32];
    let verify_master = MasterSecret::from_bytes(master_bytes);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes(master_bytes),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));
    let entry_path = runtime.admin_creds.entry_path();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static(USER_AGENT),
    );
    fp_headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static(ACCEPT_ENC),
    );
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);

    // 1. Target country (`CN` = `203.0.113.10`) receives Level 1 `Silent` WASM challenge and mints a `Silent` pass cookie:
    let cn_first = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header("x-forwarded-for", "203.0.113.10")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(cn_first.status(), StatusCode::OK);
    let cn_boot = parse_boot(&String::from_utf8(
        cn_first.into_body().collect().await?.to_bytes().to_vec(),
    )?)?;
    assert_eq!(
        cn_boot.level, 1,
        "target country CN must stay Silent (level 1)"
    );

    let cn_proof = seal_boot_proof(&cn_boot, false, 0)?;
    let cn_verify = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "203.0.113.10")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"challenge_token":"{}","sealed_proof_hex":"{cn_proof}"}}"#,
                    cn_boot.token
                ))))?,
        )
        .await?;
    assert_eq!(cn_verify.status(), StatusCode::OK);
    let cn_silent_cookie =
        extract_pass_cookie(cn_verify.headers()).ok_or("missing CN Set-Cookie")?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let cn_session_id = match verify_pass_cookie(
        &verify_master,
        &cn_silent_cookie,
        CookieVerifyParams {
            now_unix,
            ttl_secs: 14_400,
            spa_grace_secs: 60,
            proto_hash: fp.proto_hash,
        },
        None,
    ) {
        CookieVerdict::Valid {
            session_id,
            assurance: GateLevel::Silent,
            ..
        } => session_id,
        other => return Err(format!("expected Silent valid cookie, got: {other:?}").into()),
    };

    let cn_pass = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::COOKIE, format!("__sg_pass={cn_silent_cookie}"))
                .header("x-forwarded-for", "203.0.113.10")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        cn_pass.into_body().collect().await?.to_bytes().as_ref(),
        b"ORIGIN_OK:/articles/hello"
    );

    // 2. Non-target country (`US` = `8.8.4.4`) automatically steps up to Level 2 `Checkbox`:
    let us_first = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header("x-forwarded-for", "8.8.4.4")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(us_first.status(), StatusCode::OK);
    let us_boot = parse_boot(&String::from_utf8(
        us_first.into_body().collect().await?.to_bytes().to_vec(),
    )?)?;
    assert_eq!(
        us_boot.level, 2,
        "non-target country US must escalate to Checkbox"
    );

    // 3. Roaming Step-Up: CN visitor roaming to US (`8.8.4.4`) with their pre-existing `Silent` cookie
    //    is asked once for a `Checkbox` (`country_step_up_checkbox_required`), and solving it upgrades
    //    the cookie in place while preserving the EXACT `cn_session_id`!
    let roam_nav = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::COOKIE, format!("__sg_pass={cn_silent_cookie}"))
                .header("x-forwarded-for", "8.8.4.4")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let roam_boot = parse_boot(&String::from_utf8(
        roam_nav.into_body().collect().await?.to_bytes().to_vec(),
    )?)?;
    assert_eq!(roam_boot.level, 2);
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|ev| ev.country == "US" && ev.reason == "country_step_up_checkbox_required")
    );

    let roam_proof = seal_boot_proof(&roam_boot, true, 0xBEEF_1001)?;
    let roam_verify = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::COOKIE, format!("__sg_pass={cn_silent_cookie}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "8.8.4.4")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"challenge_token":"{}","sealed_proof_hex":"{roam_proof}"}}"#,
                    roam_boot.token
                ))))?,
        )
        .await?;
    assert_eq!(roam_verify.status(), StatusCode::OK);
    let upgraded_cookie =
        extract_pass_cookie(roam_verify.headers()).ok_or("missing upgraded Set-Cookie")?;
    assert!(matches!(
        verify_pass_cookie(
            &verify_master,
            &upgraded_cookie,
            CookieVerifyParams {
                now_unix: now_unix + 1,
                ttl_secs: 14_400,
                spa_grace_secs: 60,
                proto_hash: fp.proto_hash,
            },
            None,
        ),
        CookieVerdict::Valid {
            session_id,
            assurance: GateLevel::Checkbox,
            ..
        } if session_id == cn_session_id
    ));

    let roam_pass = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::COOKIE, format!("__sg_pass={upgraded_cookie}"))
                .header("x-forwarded-for", "8.8.4.4")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        roam_pass.into_body().collect().await?.to_bytes().as_ref(),
        b"ORIGIN_OK:/articles/hello"
    );

    // 4. Verified Googlebot (`66.249.66.1`, mapped to `US` in `.mmdb`) still passes `200 OK` untouched!
    let googlebot_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                )
                .header("x-forwarded-for", "66.249.66.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(googlebot_res.status(), StatusCode::OK);
    assert_eq!(
        googlebot_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .as_ref(),
        b"ORIGIN_OK:/articles/hello"
    );

    // 5. Private LAN / CGNAT IPs (`192.168.10.25`, `100.64.20.30`) fail open to `Silent` (level 1),
    //    while unmapped public IPs (`198.51.100.77`) and `"ZZ"` pseudo-country public IPs (`45.1.1.1`)
    //    step up gently to `Checkbox` (level 2, never `403`) under an active `target_countries` whitelist:
    for private_ip in ["192.168.10.25", "100.64.20.30"] {
        assert_eq!(
            fetch_html_boot_level(&client, proxy_addr, private_ip).await?,
            1,
            "private or CGNAT IP `{private_ip}` must fail open to Silent"
        );
    }
    for unmapped_public_ip in ["198.51.100.77", "45.1.1.1"] {
        assert_eq!(
            fetch_html_boot_level(&client, proxy_addr, unmapped_public_ip).await?,
            2,
            "unattributed public IP `{unmapped_public_ip}` must step up to Checkbox under target_countries whitelist"
        );
    }

    // 6. Test in-flight Silent token escalation + regional hard deny + specific `escalate_countries` override + exemptions:
    let admin_base = format!("http://{proxy_addr}{entry_path}");
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    for target_code in ["SG", "DE"] {
        let add_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{admin_base}/api/geoip/country-rule"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("x-silkgate-admin", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(format!(
                        r#"{{"country":"{target_code}","mode":"target"}}"#
                    ))))?,
            )
            .await?;
        assert_eq!(add_res.status(), StatusCode::OK);
    }

    let sg_inflight_silent_boot = fetch_html_boot(&client, proxy_addr, "101.32.10.20").await?;
    assert_eq!(sg_inflight_silent_boot.level, 1);

    let de_inflight_boot = fetch_html_boot(&client, proxy_addr, "5.9.10.11").await?;

    // Hot-reload to `target_countries = ["CN"]`, `non_target_action = "deny"`, `escalate_countries = ["SG"]`, `deny_countries = ["DE"]`:
    let put_strict = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"geoip":{"escalate_datacenter_asn":false,"escalate_asns":[],"deny_asns":[],"target_countries":["CN"],"non_target_action":"deny","escalate_countries":["SG"],"deny_countries":["DE"]}}"#,
                )))?,
        )
        .await?;
    assert_eq!(put_strict.status(), StatusCode::OK);

    // 6a. Pre-issued Silent proof from `DE` is rejected with `403` at `POST /__silkgate/verify` AND logged in Live Inspector:
    let de_proof = seal_boot_proof(&de_inflight_boot, false, 0)?;
    let de_verify_blocked = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "5.9.10.11")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"challenge_token":"{}","sealed_proof_hex":"{de_proof}"}}"#,
                    de_inflight_boot.token
                ))))?,
        )
        .await?;
    assert_eq!(de_verify_blocked.status(), StatusCode::FORBIDDEN);
    assert!(metrics.recent_intercepts().iter().any(|ev| {
        ev.path == "/__silkgate/verify"
            && ev.country == "DE"
            && ev.category == "geoip_policy"
            && ev.reason == "country_denied"
            && ev.action == "deny_403"
    }));

    // 6b. Pre-issued Silent proof from `SG` (`escalate_countries`) escalates to Checkbox and passes even under `non_target_action = "deny"`:
    let sg_silent_proof = seal_boot_proof(&sg_inflight_silent_boot, false, 0)?;
    let sg_verify_step1 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "101.32.10.20")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"challenge_token":"{}","sealed_proof_hex":"{sg_silent_proof}"}}"#,
                    sg_inflight_silent_boot.token
                ))))?,
        )
        .await?;
    assert_eq!(sg_verify_step1.status(), StatusCode::OK);
    let sg_step1_json: VerifyResponseJson =
        serde_json::from_slice(&sg_verify_step1.into_body().collect().await?.to_bytes())?;
    assert_eq!(sg_step1_json.status, "escalate");
    let sg_next_boot = sg_step1_json
        .next
        .ok_or("missing escalated Checkbox boot")?;
    assert_eq!(sg_next_boot.level, 2);

    let sg_cb_proof = seal_boot_proof(&sg_next_boot, true, 0xBEEF_2002)?;
    let sg_verify_step2 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "101.32.10.20")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"challenge_token":"{}","sealed_proof_hex":"{sg_cb_proof}"}}"#,
                    sg_next_boot.token
                ))))?,
        )
        .await?;
    assert_eq!(sg_verify_step2.status(), StatusCode::OK);
    let sg_cookie =
        extract_pass_cookie(sg_verify_step2.headers()).ok_or("missing SG Set-Cookie")?;
    let sg_authed = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/hello"))
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, ACCEPT_ENC)
                .header(header::USER_AGENT, USER_AGENT)
                .header(header::COOKIE, format!("__sg_pass={sg_cookie}"))
                .header("x-forwarded-for", "101.32.10.20")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sg_authed.status(), StatusCode::OK);

    // 6c. `DE` and `US` receive `403` across pages, static `/app.js`, `/__silkgate/challenge`, and `ForwardAuth`:
    for blocked_ip in ["5.9.10.11", "8.8.4.4"] {
        for path in [
            "/articles/hello",
            "/app.js",
            "/__silkgate/challenge?return_to=/",
        ] {
            let res = client
                .request(
                    Request::builder()
                        .uri(format!("http://{proxy_addr}{path}"))
                        .header(header::ACCEPT, "text/html")
                        .header(header::USER_AGENT, USER_AGENT)
                        .header("x-forwarded-for", blocked_ip)
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {blocked_ip} on {path}"
            );
        }

        let fa_res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                    .header("x-original-uri", "/app.js")
                    .header("x-original-method", "GET")
                    .header("x-original-host", "example.com")
                    .header("x-forwarded-for", blocked_ip)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(fa_res.status(), StatusCode::FORBIDDEN);
    }

    // Even under `non_target_action = "deny"`, unattributed public IPs (`198.51.100.77`, `45.1.1.1`)
    // degrade safely to Level 2 Checkbox (`200 OK` challenge HTML) rather than issuing a false-positive `403`:
    for unmapped_public_ip in ["198.51.100.77", "45.1.1.1"] {
        assert_eq!(
            fetch_html_boot_level(&client, proxy_addr, unmapped_public_ip).await?,
            2
        );
    }

    // 6d. Exemptions (`level = "exempt"`, ACME HTTP-01, `X-Silkgate-Bypass`, `allow_ips`, Web Admin) always win,
    //     including on `GET /__silkgate/challenge` when `return_to` targets an exempt route or client IP is in `allow_ips`:
    for (ip, path, use_bypass) in [
        ("5.9.10.11", "/api/webhook/stripe", false),
        (
            "5.9.10.11",
            "/__silkgate/challenge?return_to=/api/webhook/stripe",
            false,
        ),
        (
            "5.9.99.99",
            "/__silkgate/challenge?return_to=/articles/hello",
            false,
        ),
        ("8.8.4.4", "/.well-known/acme-challenge/tok123", false),
        ("5.9.10.11", "/articles/hello", true),
        ("5.9.99.99", "/articles/hello", false),
    ] {
        let mut builder = Request::builder()
            .uri(format!("http://{proxy_addr}{path}"))
            .header(header::USER_AGENT, "Stripe/1.0")
            .header("x-forwarded-for", ip);
        if use_bypass {
            builder = builder.header("x-silkgate-bypass", BYPASS_TOKEN);
        }
        let res = client
            .request(builder.body(Full::new(Bytes::new()))?)
            .await?;
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "exemption failed for ip={ip} path={path} bypass={use_bypass}"
        );
    }

    let admin_from_denied_country = client
        .request(
            Request::builder()
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-forwarded-for", "5.9.10.11")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(admin_from_denied_country.status(), StatusCode::OK);

    // 7. Observe mode preview logs `observe_deny_403` (`country_denied`) while forwarding `200 OK`:
    let _ = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"protection_mode":"observe"}"#,
                )))?,
        )
        .await?;
    let observe_de = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/articles/observe-check"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, USER_AGENT)
                .header("x-forwarded-for", "5.9.10.11")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(observe_de.status(), StatusCode::OK);
    assert_eq!(
        observe_de.into_body().collect().await?.to_bytes().as_ref(),
        b"ORIGIN_OK:/articles/observe-check"
    );
    // In Observe mode, `GET /__silkgate/challenge` also renders cleanly instead of returning a country `403`:
    let observe_challenge_de = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://{proxy_addr}/__silkgate/challenge?return_to=/articles/observe-check"
                ))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, USER_AGENT)
                .header("x-forwarded-for", "5.9.10.11")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(observe_challenge_de.status(), StatusCode::OK);

    let snap = metrics.snapshot();
    assert!(snap.country_escalations_total >= 2);
    assert!(
        snap.top_countries
            .iter()
            .any(|c| c.country == "CN" && c.allowed >= 1)
    );
    assert!(
        snap.top_countries
            .iter()
            .any(|c| c.country == "US" && c.challenged >= 1 && c.denied >= 1)
    );
    assert!(
        snap.top_countries
            .iter()
            .any(|c| c.country == "DE" && c.denied >= 1)
    );
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|ev| ev.country == "DE"
                && ev.reason == "country_denied"
                && ev.action == "observe_deny_403")
    );

    let _ = shutdown_tx.send(true);
    let _ = origin_shutdown.send(true);
    Ok(())
}
