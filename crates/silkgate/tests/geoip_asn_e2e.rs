//! End-to-end tests for offline `.mmdb` ASN/Country lookup, zero-false-positive cloud datacenter
//! escalation (`Silent -> Checkbox`), 1-click Admin ASN blocking, and `silkgate geoip update`.

mod common;

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::{Digest, Sha256};
use silkgate::cli::run_cli;
use silkgate::config::{ConfigStore, MasterSecret};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::geoip::GeoIpResolver;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

// --- Minimal Spec-Compliant `MaxMind` DB v2 (`ip_version = 4`, `record_size = 24`) Fixture Encoder ---

fn encode_mmdb_string(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 29 {
        let len_u8 = u8::try_from(len).unwrap_or(0);
        out.push(0x40 | len_u8);
    } else {
        let extra = u8::try_from(len.saturating_sub(29)).unwrap_or(0);
        out.push(0x40 | 0x1d);
        out.push(extra);
    }
    out.extend_from_slice(bytes);
}

fn encode_mmdb_uint16(out: &mut Vec<u8>, val: u16) {
    if val == 0 {
        out.push(0xa0);
    } else if val <= 0x00ff {
        out.push(0xa1);
        out.push(u8::try_from(val).unwrap_or(0));
    } else {
        out.push(0xa2);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_mmdb_uint32(out: &mut Vec<u8>, val: u32) {
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0);
    match first_non_zero {
        None => out.push(0xc0),
        Some(start) => {
            let slice = be.get(start..).unwrap_or(&[]);
            let len_u8 = u8::try_from(slice.len()).unwrap_or(0);
            out.push(0xc0 | len_u8);
            out.extend_from_slice(slice);
        }
    }
}

fn encode_mmdb_uint64(out: &mut Vec<u8>, val: u64) {
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0);
    match first_non_zero {
        None => {
            out.push(0x00);
            out.push(2);
        }
        Some(start) => {
            let slice = be.get(start..).unwrap_or(&[]);
            let len_u8 = u8::try_from(slice.len()).unwrap_or(0);
            out.push(len_u8);
            out.push(2);
            out.extend_from_slice(slice);
        }
    }
}

#[derive(Clone, Copy)]
struct TrieNode {
    left: Option<NodeTarget>,
    right: Option<NodeTarget>,
}

#[derive(Clone, Copy)]
enum NodeTarget {
    Child(usize),
    DataOffset(u32),
}

fn build_ipv4_slash8_mmdb(database_type: &str, entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut nodes = vec![TrieNode {
        left: None,
        right: None,
    }];
    let mut data_section = Vec::new();

    for (first_octet, encoded_record) in entries {
        let data_offset = u32::try_from(data_section.len()).unwrap_or(0);
        data_section.extend_from_slice(encoded_record);

        let mut current = 0_usize;
        for bit_pos in (0..8).rev() {
            let bit_is_one = ((first_octet >> bit_pos) & 1) == 1;
            if bit_pos == 0 {
                if let Some(node) = nodes.get_mut(current) {
                    if bit_is_one {
                        node.right = Some(NodeTarget::DataOffset(data_offset));
                    } else {
                        node.left = Some(NodeTarget::DataOffset(data_offset));
                    }
                }
            } else {
                let existing_child = nodes.get(current).and_then(|node| {
                    let slot = if bit_is_one { node.right } else { node.left };
                    match slot {
                        Some(NodeTarget::Child(idx)) => Some(idx),
                        _ => None,
                    }
                });
                let next_idx = if let Some(idx) = existing_child {
                    idx
                } else {
                    let new_idx = nodes.len();
                    nodes.push(TrieNode {
                        left: None,
                        right: None,
                    });
                    if let Some(node) = nodes.get_mut(current) {
                        if bit_is_one {
                            node.right = Some(NodeTarget::Child(new_idx));
                        } else {
                            node.left = Some(NodeTarget::Child(new_idx));
                        }
                    }
                    new_idx
                };
                current = next_idx;
            }
        }
    }

    let node_count = u32::try_from(nodes.len()).unwrap_or(0);
    let resolve_record = |target: Option<NodeTarget>| -> u32 {
        match target {
            None => node_count,
            Some(NodeTarget::Child(idx)) => u32::try_from(idx).unwrap_or(node_count),
            Some(NodeTarget::DataOffset(offset)) => node_count + 16 + offset,
        }
    };

    let mut image = Vec::new();
    for node in &nodes {
        let left_val = resolve_record(node.left).to_be_bytes();
        let right_val = resolve_record(node.right).to_be_bytes();
        image.extend_from_slice(left_val.get(1..4).unwrap_or(&[0, 0, 0]));
        image.extend_from_slice(right_val.get(1..4).unwrap_or(&[0, 0, 0]));
    }
    image.extend_from_slice(&[0_u8; 16]);
    image.extend_from_slice(&data_section);

    image.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    image.push(0xe9); // Metadata map with 9 keys
    encode_mmdb_string(&mut image, "binary_format_major_version");
    encode_mmdb_uint16(&mut image, 2);
    encode_mmdb_string(&mut image, "binary_format_minor_version");
    encode_mmdb_uint16(&mut image, 0);
    encode_mmdb_string(&mut image, "build_epoch");
    encode_mmdb_uint64(&mut image, 1_760_000_000);
    encode_mmdb_string(&mut image, "database_type");
    encode_mmdb_string(&mut image, database_type);
    encode_mmdb_string(&mut image, "description");
    image.push(0xe1);
    encode_mmdb_string(&mut image, "en");
    encode_mmdb_string(&mut image, "SilkGate Synthetic Test MMDB");
    encode_mmdb_string(&mut image, "ip_version");
    encode_mmdb_uint16(&mut image, 4);
    encode_mmdb_string(&mut image, "languages");
    image.push(0x01);
    image.push(4);
    encode_mmdb_string(&mut image, "en");
    encode_mmdb_string(&mut image, "node_count");
    encode_mmdb_uint32(&mut image, node_count);
    encode_mmdb_string(&mut image, "record_size");
    encode_mmdb_uint16(&mut image, 24);
    image
}

fn build_test_asn_mmdb() -> Vec<u8> {
    let encode_asn = |asn: u32, org: &str| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(0xe2);
        encode_mmdb_string(&mut buf, "autonomous_system_number");
        encode_mmdb_uint32(&mut buf, asn);
        encode_mmdb_string(&mut buf, "autonomous_system_organization");
        encode_mmdb_string(&mut buf, org);
        buf
    };
    build_ipv4_slash8_mmdb(
        "GeoLite2-ASN",
        &[
            (5, encode_asn(24_940, "Hetzner Online GmbH")),
            (203, encode_asn(4_134, "Chinanet")),
        ],
    )
}

fn build_test_country_mmdb() -> Vec<u8> {
    let encode_country = |iso: &str| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(0xe1);
        encode_mmdb_string(&mut buf, "country");
        buf.push(0xe1);
        encode_mmdb_string(&mut buf, "iso_code");
        encode_mmdb_string(&mut buf, iso);
        buf
    };
    build_ipv4_slash8_mmdb(
        "GeoLite2-Country",
        &[(5, encode_country("DE")), (203, encode_country("CN"))],
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in Sha256::digest(bytes).as_slice() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

async fn spawn_origin() -> Result<(SocketAddr, watch::Sender<bool>), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let service = service_fn(|_req| async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"ORIGIN_OK")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

#[tokio::test]
async fn datacenter_asn_escalates_silent_to_checkbox_while_residential_stays_silent_and_admin_blocks()
-> TestResult {
    let dir = common::TempTestDir::new("geoip-e2e")?;
    let asn_path = dir.join("silkgate-asn.mmdb");
    let country_path = dir.join("silkgate-country.mmdb");
    fs::write(&asn_path, build_test_asn_mmdb())?;
    fs::write(&country_path, build_test_country_mmdb())?;

    let (origin_addr, origin_shutdown) = spawn_origin().await?;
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
auth_token = \"sg_geoip_test_admin_token_2026\"

[geoip]
asn_db_file = \"{}\"
country_db_file = \"{}\"
escalate_datacenter_asn = true

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
            asn_path.display(),
            country_path.display()
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let master = MasterSecret::from_bytes([0x42; 32]);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x42; 32]),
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
    let admin_base = format!("http://{proxy_addr}{entry_path}");
    let bearer = "Bearer sg_geoip_test_admin_token_2026";

    // 1. Blue Team: Residential ISP visitor (`203.0.113.9` -> AS4134 Chinanet CN) receives Level 1 Silent!
    let res_isp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header("x-forwarded-for", "203.0.113.9")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_isp.status(), StatusCode::OK);
    let body_isp = String::from_utf8(res_isp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        body_isp.contains("\"level\":1"),
        "expected residential ISP visitor to receive Silent level=1, got: {body_isp}"
    );

    // 2. Red Team: Cloud Datacenter visitor (`5.161.88.12` -> AS24940 Hetzner DE) escalates Silent -> Checkbox!
    let res_dc = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header("x-forwarded-for", "5.161.88.12")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_dc.status(), StatusCode::OK);
    let body_dc = String::from_utf8(res_dc.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        body_dc.contains("\"level\":2"),
        "expected Hetzner datacenter ASN to escalate to Checkbox level=2, got: {body_dc}"
    );

    // 3. ForwardAuth `/__silkgate/challenge` ALSO escalates datacenter ASNs to Level 2 Checkbox!
    let res_fa = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://{proxy_addr}/__silkgate/challenge?return_to=/articles/1"
                ))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header("x-forwarded-for", "5.161.88.12")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let body_fa = String::from_utf8(res_fa.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(body_fa.contains("\"level\":2"));

    // 4. Blue Team: Verified human on datacenter VPN (`5.161.88.12`) holding a valid pass cookie passes straight to origin!
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static("Mozilla/5.0 Chrome/135.0"),
    );
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_cookie = mint_pass_cookie(&master, now_unix, 14_400, 99_001, fp.proto_hash);
    let res_authed_dc = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header(header::COOKIE, format!("__sg_pass={pass_cookie}"))
                .header("x-forwarded-for", "5.161.88.12")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_authed_dc.status(), StatusCode::OK);
    let origin_bytes = res_authed_dc.into_body().collect().await?.to_bytes();
    assert_eq!(origin_bytes.as_ref(), b"ORIGIN_OK");

    // 5. Verify telemetry snapshot & intercept stream enrichment:
    let snap = metrics.snapshot();
    assert_eq!(snap.datacenter_escalations_total, 1);
    assert!(
        snap.top_asns
            .iter()
            .any(|item| item.asn == 24_940 && item.is_datacenter)
    );
    let recent = metrics.recent_intercepts();
    assert!(recent.iter().any(|rec| {
        rec.asn == Some(24_940)
            && rec.country == "DE"
            && rec.is_datacenter
            && rec.reason == "datacenter_asn_escalated"
    }));

    // 6. Admin API `POST /api/geoip/asn-rule`: negative private ASN rejected (400), valid emergency block (403)!
    let bad_rule_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{admin_base}/api/geoip/asn-rule"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"asn":64512,"mode":"deny"}"#,
                )))?,
        )
        .await?;
    assert_eq!(bad_rule_res.status(), StatusCode::BAD_REQUEST);

    let block_rule_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{admin_base}/api/geoip/asn-rule"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"asn":24940,"mode":"deny"}"#,
                )))?,
        )
        .await?;
    assert_eq!(block_rule_res.status(), StatusCode::OK);

    let res_blocked = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/articles/1"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header("x-forwarded-for", "5.161.88.12")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_blocked.status(), StatusCode::FORBIDDEN);

    let _ = shutdown_tx.send(true);
    let _ = origin_shutdown.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn cli_geoip_update_follows_redirects_verifies_sha256_and_rejects_tampering() -> TestResult {
    let dir = common::TempTestDir::new("geoip-cli-update")?;
    let asn_bytes = Arc::new(build_test_asn_mmdb());
    let country_bytes = Arc::new(build_test_country_mmdb());
    let asn_sha = sha256_hex(&asn_bytes);
    let country_sha = sha256_hex(&country_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mirror_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let asn_for_srv = Arc::clone(&asn_bytes);
    let country_for_srv = Arc::clone(&country_bytes);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let asn_blob = Arc::clone(&asn_for_srv);
                    let country_blob = Arc::clone(&country_for_srv);
                    let asn_digest = asn_sha.clone();
                    let country_digest = country_sha.clone();
                    tokio::spawn(async move {
                        let service = service_fn(move |req| {
                            let asn_blob = Arc::clone(&asn_blob);
                            let country_blob = Arc::clone(&country_blob);
                            let asn_digest = asn_digest.clone();
                            let country_digest = country_digest.clone();
                            async move {
                                let resp = match req.uri().path() {
                                    "/good/latest/origin-asn.mmdb" => Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header(header::LOCATION, "/cdn/origin-asn.mmdb")
                                        .body(Full::new(Bytes::new())),
                                    "/cdn/origin-asn.mmdb"
                                    | "/tampered/latest/origin-asn.mmdb" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(asn_blob.as_ref().clone()))),
                                    "/good/checksum/origin-asn.mmdb.sha256" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(format!(
                                            "{asn_digest}  origin-asn.mmdb\n"
                                        )))),
                                    "/good/latest/user-country.mmdb" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(
                                            country_blob.as_ref().clone(),
                                        ))),
                                    "/good/checksum/user-country.mmdb.sha256" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(format!(
                                            "{country_digest}  user-country.mmdb\n"
                                        )))),
                                    "/tampered/checksum/origin-asn.mmdb.sha256" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(
                                            b"0000000000000000000000000000000000000000000000000000000000000000  origin-asn.mmdb\n",
                                        ))),
                                    _ => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::new())),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    });

    let asn_dest = dir.join("data/silkgate-asn.mmdb");
    let country_dest = dir.join("data/silkgate-country.mmdb");
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "\
[geoip]
asn_db_file = \"{}\"
country_db_file = \"{}\"
",
            asn_dest.display(),
            country_dest.display()
        ),
    )?;

    // 1. Positive: `silkgate geoip update` follows 302 redirect, verifies SHA-256, and writes `.mmdb` atomically:
    let ok_code = run_cli(&[
        String::from("geoip"),
        String::from("update"),
        String::from("--config"),
        cfg_path.display().to_string(),
        String::from("--base-url"),
        format!("http://{mirror_addr}/good"),
    ])
    .await;
    assert_eq!(ok_code, ExitCode::SUCCESS);
    assert!(asn_dest.is_file());
    assert!(country_dest.is_file());

    let cfg = silkgate::config::SilkGateConfig::from_file(&cfg_path)?;
    let resolver = GeoIpResolver::from_config(&cfg.geoip);
    assert_eq!(resolver.status(), (true, true));
    let identity = resolver.lookup("5.161.88.12".parse()?, &cfg.geoip, 1_760_000_050);
    assert_eq!(identity.asn, Some(24_940));
    assert_eq!(identity.country_code, "DE");
    assert!(identity.is_datacenter);

    // 2. Negative: Tampered SHA-256 checksum MUST fail and leave the valid `.mmdb` untouched:
    let tampered_code = run_cli(&[
        String::from("geoip"),
        String::from("update"),
        String::from("--config"),
        cfg_path.display().to_string(),
        String::from("--base-url"),
        format!("http://{mirror_addr}/tampered"),
    ])
    .await;
    assert_eq!(tampered_code, ExitCode::FAILURE);
    assert_eq!(fs::read(&asn_dest)?, *asn_bytes);

    // 3. Negative: Missing `update` verb fails cleanly:
    let bad_verb = run_cli(&[String::from("geoip")]).await;
    assert_eq!(bad_verb, ExitCode::FAILURE);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
