//! Unit tests for `proxy::{geoip_update, bot_feeds, trusted_ip, verify_endpoint}` edge and failure paths.

use std::convert::Infallible;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::admin_mount::{
    SamePortAdminMatch, match_same_port_admin, session_rate_limited_response,
};
use super::bot_feeds::{BotFeedManager, spawn_bot_feed_sync_loop};
use super::fcrdns::FcrDnsVerifier;
use super::geoip_update::update_public_mmdb_databases;
use super::handlers::ProxyRuntime;
use super::listener::serve_reloadable_tcp_listener;
use super::trusted_ip::{PeerTransport, resolve_client_identity, resolve_rfc7239_forwarded};
use crate::config::{
    BotsConfig, ConfigStore, EventLogMode, GeoIpConfig, MasterSecret, RemoteBotFeedConfig,
    SilkGateConfig,
};
use crate::core::bot_feeds::RemoteFeedTarget;
use crate::core::bots::VerifiedCrawlerIdentity;
use crate::core::diagnostics::UntrustedPeerObservation;
use crate::core::metrics::GatewayMetrics;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-proxy-sv-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn build_minimal_test_mmdb() -> Vec<u8> {
    let push_str = |buffer: &mut Vec<u8>, value: &str| {
        buffer.push(0x40 | u8::try_from(value.len()).unwrap_or(0));
        buffer.extend_from_slice(value.as_bytes());
    };
    let mut record = Vec::new();
    record.push(0xe2);
    push_str(&mut record, "autonomous_system_number");
    record.extend_from_slice(&[0xc4, 0x00, 0x00, 0x61, 0x6c]);
    push_str(&mut record, "registered_country");
    record.push(0xe1);
    push_str(&mut record, "iso_code");
    push_str(&mut record, "DE");

    let mut image = Vec::new();
    image.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x11]);
    image.extend_from_slice(&[0_u8; 16]);
    image.extend_from_slice(&record);
    image.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    image.push(0xe9);
    push_str(&mut image, "binary_format_major_version");
    image.extend_from_slice(&[0xa1, 2]);
    push_str(&mut image, "binary_format_minor_version");
    image.push(0xa0);
    push_str(&mut image, "build_epoch");
    image.extend_from_slice(&[0x04, 2, 0x68, 0x00, 0x00, 0x00]);
    push_str(&mut image, "database_type");
    push_str(&mut image, "GeoLite2-ASN");
    push_str(&mut image, "description");
    image.push(0xe1);
    push_str(&mut image, "en");
    push_str(&mut image, "Test");
    push_str(&mut image, "ip_version");
    image.extend_from_slice(&[0xa1, 4]);
    push_str(&mut image, "languages");
    image.extend_from_slice(&[0x01, 4]);
    push_str(&mut image, "en");
    push_str(&mut image, "node_count");
    image.extend_from_slice(&[0xc1, 1]);
    push_str(&mut image, "record_size");
    image.extend_from_slice(&[0xa1, 24]);
    image
}

async fn spawn_feed_and_mmdb_mirror() -> Result<(SocketAddr, String), Box<dyn Error + Send + Sync>>
{
    let valid_mmdb = Arc::new(build_minimal_test_mmdb());
    let valid_mmdb_sha = encode_hex_bytes(&Sha256::digest(valid_mmdb.as_slice()));

    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = server_listener.local_addr()?;
    let mmdb_for_srv = Arc::clone(&valid_mmdb);
    let sha_for_srv = valid_mmdb_sha.clone();

    tokio::spawn(async move {
        while let Ok((stream, _)) = server_listener.accept().await {
            let mmdb = Arc::clone(&mmdb_for_srv);
            let sha = sha_for_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let mmdb = Arc::clone(&mmdb);
                    let sha = sha.clone();
                    async move {
                        let path = req.uri().path();
                        let if_none_match = req
                            .headers()
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let resp = match path {
                            "/ok/checksum/origin-asn.mmdb.sha256"
                            | "/ok/checksum/user-country.mmdb.sha256" => {
                                Response::new(Full::new(Bytes::from(format!("{sha}  db.mmdb\n"))))
                            }
                            "/ok/latest/origin-asn.mmdb" => Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "/ok/blob/db.mmdb")
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            "/ok/blob/db.mmdb" | "/ok/latest/user-country.mmdb" => {
                                Response::new(Full::new(Bytes::from(mmdb.as_ref().clone())))
                            }
                            "/bad-sha/checksum/origin-asn.mmdb.sha256" => {
                                Response::new(Full::new(Bytes::from_static(&[0x30; 64])))
                            }
                            "/bad-sha/latest/origin-asn.mmdb" => {
                                Response::new(Full::new(Bytes::from_static(b"tampered")))
                            }
                            "/not-mmdb/checksum/origin-asn.mmdb.sha256" => {
                                let bogus_sha = encode_hex_bytes(&Sha256::digest(b"plain-text"));
                                Response::new(Full::new(Bytes::from(bogus_sha)))
                            }
                            "/not-mmdb/latest/origin-asn.mmdb" => {
                                Response::new(Full::new(Bytes::from_static(b"plain-text")))
                            }
                            "/ssrf/checksum/origin-asn.mmdb.sha256" => Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "http://10.0.0.1/evil")
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            "/loop/checksum/origin-asn.mmdb.sha256" => Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, "/loop/checksum/origin-asn.mmdb.sha256")
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            "/feed-redir.json" => Response::builder()
                                .status(StatusCode::TEMPORARY_REDIRECT)
                                .header(header::LOCATION, "/feed.json")
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            "/feed.json" => {
                                if if_none_match == "\"v1\"" {
                                    Response::builder()
                                        .status(StatusCode::NOT_MODIFIED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::ETAG, "\"v1\"")
                                        .header(
                                            header::LAST_MODIFIED,
                                            "Wed, 15 Dec 2026 00:00:00 GMT",
                                        )
                                        .body(Full::new(Bytes::from_static(
                                            br#"{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}"#,
                                        )))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                                }
                            }
                            "/slow-feed.json" => {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}"#,
                                    )))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                            }
                            "/poison-feed.json" => {
                                Response::new(Full::new(Bytes::from_static(br#"["0.0.0.0/0"]"#)))
                            }
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, valid_mmdb_sha))
}

#[tokio::test]
async fn geoip_updater_covers_redirects_sha_mismatch_non_mmdb_and_ssrf_guards() -> TestResult {
    let dir = unique_temp_dir("mmdb-mirror");
    fs::create_dir_all(&dir)?;
    let (addr, valid_mmdb_sha) = spawn_feed_and_mmdb_mirror().await?;

    let geo_cfg = GeoIpConfig {
        asn_db_file: dir.join("origin-asn.mmdb"),
        country_db_file: dir.join("user-country.mmdb"),
        ..GeoIpConfig::default()
    };

    for failing_prefix in ["bad-sha", "not-mmdb", "ssrf", "loop", "missing"] {
        let base = format!("http://{addr}/{failing_prefix}");
        assert!(
            update_public_mmdb_databases(&geo_cfg, Some(&base))
                .await
                .is_err()
        );
    }
    let ok_report =
        update_public_mmdb_databases(&geo_cfg, Some(&format!("http://{addr}/ok"))).await?;
    assert_eq!(ok_report.asn_sha256, valid_mmdb_sha);
    assert!(geo_cfg.asn_db_file.is_file() && geo_cfg.country_db_file.is_file());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn bot_feed_manager_covers_redirects_304_poisoning_and_background_sync_loop() -> TestResult {
    let dir = unique_temp_dir("feeds-mirror");
    fs::create_dir_all(&dir)?;
    let (addr, _) = spawn_feed_and_mmdb_mirror().await?;

    let cache_file = dir.join("bot_feeds_cache.json");
    let mut bots_cfg = BotsConfig {
        auto_sync_official_feeds: false,
        feeds_cache_file: cache_file.clone(),
        remote_feeds: Vec::new(),
        ..BotsConfig::default()
    };
    let manager = BotFeedManager::default();
    let empty_view = manager.sync_now().await;
    assert_eq!(empty_view.configured_feeds, 0);

    bots_cfg.remote_feeds = vec![RemoteBotFeedConfig {
        name: String::from("oai_mirror"),
        url: format!("http://{addr}/feed-redir.json"),
        target: RemoteFeedTarget::OaiSearchBot,
    }];
    manager.reconcile_configured_specs(&bots_cfg);
    let first_sync = manager.sync_now().await;
    assert_eq!(first_sync.synced_prefixes, 1);
    assert_eq!(first_sync.last_error, None);

    let reloaded_mgr = BotFeedManager::from_config(&bots_cfg);
    assert_eq!(reloaded_mgr.status_view(&bots_cfg).synced_prefixes, 1);
    assert!(reloaded_mgr.matches_verified_identity(
        VerifiedCrawlerIdentity::OaiSearchBot,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        &[],
    ));
    let custom_static = [IpNet::from_str("203.0.113.0/24")?];
    let mapped_custom = Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped();
    assert!(reloaded_mgr.matches_verified_identity(
        VerifiedCrawlerIdentity::Googlebot,
        IpAddr::V6(mapped_custom),
        &custom_static,
    ));

    bots_cfg.remote_feeds = vec![
        RemoteBotFeedConfig {
            name: String::from("oai_direct"),
            url: format!("http://{addr}/feed.json"),
            target: RemoteFeedTarget::OaiSearchBot,
        },
        RemoteBotFeedConfig {
            name: String::from("poison"),
            url: format!("http://{addr}/poison-feed.json"),
            target: RemoteFeedTarget::Googlebot,
        },
    ];
    reloaded_mgr.reconcile_configured_specs(&bots_cfg);
    let _ = reloaded_mgr.sync_now().await;
    let conditional_sync = reloaded_mgr.sync_now().await;
    assert_eq!(conditional_sync.synced_prefixes, 1);
    assert!(conditional_sync.last_error.is_some());

    let mut full_cfg = SilkGateConfig::default_local();
    full_cfg.bots = BotsConfig {
        auto_sync_official_feeds: false,
        feeds_cache_file: cache_file,
        remote_feeds: vec![RemoteBotFeedConfig {
            name: String::from("oai_direct"),
            url: format!("http://{addr}/feed.json"),
            target: RemoteFeedTarget::OaiSearchBot,
        }],
        ..BotsConfig::default()
    };
    let store = Arc::new(ConfigStore::in_memory(full_cfg)?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let loop_handle = spawn_bot_feed_sync_loop(store, Arc::new(reloaded_mgr), shutdown_rx);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = shutdown_tx.send(true);
    let _ = loop_handle.await;

    // M7 Regression: An already-running `sync_now`, a second `sync_now` queued on `sync_gate`, AND
    // a delayed spawned task that does not begin executing `sync_now` until AFTER `reconcile_configured_specs`
    // clears the feed MUST ALL honor the authoritative reconciled specifications and NEVER restore removed CIDRs:
    let slow_bots = BotsConfig {
        auto_sync_official_feeds: false,
        feeds_cache_file: dir.join("race_cache.json"),
        remote_feeds: vec![RemoteBotFeedConfig {
            name: String::from("slow_oai"),
            url: format!("http://{addr}/slow-feed.json"),
            target: RemoteFeedTarget::OaiSearchBot,
        }],
        ..BotsConfig::default()
    };
    let cleared_bots = BotsConfig {
        auto_sync_official_feeds: false,
        feeds_cache_file: dir.join("race_cache.json"),
        remote_feeds: Vec::new(),
        ..BotsConfig::default()
    };
    let race_mgr = Arc::new(BotFeedManager::from_config(&slow_bots));
    let delayed_start_gate = Arc::new(tokio::sync::Notify::new());

    let mgr_for_running = Arc::clone(&race_mgr);
    let running_handle = tokio::spawn(async move { mgr_for_running.sync_now().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mgr_for_queued = Arc::clone(&race_mgr);
    let queued_handle = tokio::spawn(async move { mgr_for_queued.sync_now().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mgr_for_delayed = Arc::clone(&race_mgr);
    let gate_for_delayed = Arc::clone(&delayed_start_gate);
    let delayed_handle = tokio::spawn(async move {
        gate_for_delayed.notified().await;
        mgr_for_delayed.sync_now().await
    });

    // Reconcile to `cleared_bots` BEFORE `delayed_handle` even enters `sync_now()`:
    race_mgr.reconcile_configured_specs(&cleared_bots);
    delayed_start_gate.notify_one();

    for status in [
        running_handle.await?,
        queued_handle.await?,
        delayed_handle.await?,
    ] {
        assert_eq!(status.configured_feeds, 0);
        assert_eq!(status.synced_prefixes, 0);
    }
    assert!(!race_mgr.matches_verified_identity(
        VerifiedCrawlerIdentity::OaiSearchBot,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        &[],
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn trusted_ip_covers_unix_socket_untrusted_observations_and_rfc7239_edge_cases() {
    let cfg = SilkGateConfig::default_local();

    let mut uds_headers = HeaderMap::new();
    uds_headers.insert(
        "x-real-ip",
        HeaderValue::from_static("::ffff:198.51.100.77"),
    );
    let uds_resolved = resolve_client_identity(PeerTransport::UnixSocket, &uds_headers, &cfg);
    assert_eq!(
        uds_resolved.client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
    );
    assert!(uds_resolved.via_trusted_proxy);
    assert!(uds_resolved.missing_forwarded_proto);

    let mut hdr_with_xff = HeaderMap::new();
    hdr_with_xff.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
    let private_peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 12345),
        terminated_tls: true,
    };
    let priv_with_hdr = resolve_client_identity(private_peer, &hdr_with_xff, &cfg);
    assert_eq!(
        priv_with_hdr.untrusted_peer_observation,
        Some(UntrustedPeerObservation::PrivateProxyWithHeaders(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))
        ))
    );
    let priv_no_hdr = resolve_client_identity(private_peer, &HeaderMap::new(), &cfg);
    assert_eq!(priv_no_hdr.untrusted_peer_observation, None);

    let public_peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 12345),
        terminated_tls: false,
    };
    let pub_with_hdr = resolve_client_identity(public_peer, &hdr_with_xff, &cfg);
    assert_eq!(
        pub_with_hdr.untrusted_peer_observation,
        Some(UntrustedPeerObservation::PublicPeerWithProxyHeaders(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))
        ))
    );
    let pub_direct = resolve_client_identity(public_peer, &HeaderMap::new(), &cfg);
    assert_eq!(
        pub_direct.untrusted_peer_observation,
        Some(UntrustedPeerObservation::PublicPeerDirect)
    );

    for malformed_forwarded in [
        " , for=_obfuscated;proto=https",
        "for=unknown;host=app.example.com",
        "for=\"[2001:db8::1]:notaport\";proto=https",
        "for=\"[2001:db8::1]trailing\";proto=https",
        "for=198.51.100.1:notaport;proto=http",
        "for=\"198.51.100.1\\\"evil\";proto=https",
        "for=198.51.100.1\"bad;proto=https",
        "invalid_token_without_equals;for=127.0.0.1;proto=https",
    ] {
        let mut hdrs = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(malformed_forwarded) {
            hdrs.insert("forwarded", val);
            let _ = resolve_rfc7239_forwarded(&hdrs, &cfg);
        }
    }
}

#[tokio::test]
async fn verify_endpoint_covers_malformed_requests_event_log_and_rate_limit() -> TestResult {
    let dir = unique_temp_dir("verify-ep");
    fs::create_dir_all(&dir)?;
    let log_file = dir.join("events.jsonl");

    let mut cfg = SilkGateConfig::default_local();
    cfg.security.verify_rate_limit_per_min = 6;
    cfg.gearbox.enabled = true;
    cfg.logging.event_log = EventLogMode::File;
    cfg.logging.file = log_file.clone();

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x7E; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let rt_clone = Arc::clone(&runtime);
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(listener, None, rt_clone, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let verify_url = format!("http://{addr}/__silkgate/verify");

    for bad_body in [
        Bytes::from(vec![b'x'; 9 * 1024]),
        Bytes::from_static(b"{bad-json"),
        Bytes::from_static(br#"{"challenge_token":"abc","sealed_proof_hex":"zzzz"}"#),
    ] {
        let bad_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(&verify_url)
                    .body(Full::new(bad_body))?,
            )
            .await?;
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);
    }

    let ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/135.0.0.0 Safari/537.36";
    let dummy_64_hex = "00".repeat(silkgate_proto::wire::SEALED_TELEMETRY_LEN);
    let payload_json =
        format!(r#"{{"challenge_token":"invalid_token","sealed_proof_hex":"{dummy_64_hex}"}}"#);

    let reject_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&verify_url)
                .header(header::USER_AGENT, ua)
                .body(Full::new(Bytes::from(payload_json.clone())))?,
        )
        .await?;
    assert_eq!(reject_res.status(), StatusCode::FORBIDDEN);

    let mut saw_429 = false;
    for _ in 0..8 {
        let res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(&verify_url)
                    .header(header::USER_AGENT, ua)
                    .body(Full::new(Bytes::from(payload_json.clone())))?,
            )
            .await?;
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429);

    runtime.event_log.flush();
    assert!(log_file.is_file());

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn same_port_admin_matcher_and_session_rate_limit_response_cover_query_and_boundary_cases()
-> TestResult {
    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let runtime = ProxyRuntime::new(
        store,
        MasterSecret::from_bytes([0x51; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    );
    let entry_path = runtime.admin_creds.entry_path();

    let redirect_with_query = match_same_port_admin(&runtime, &entry_path, Some("tab=policies"));
    assert!(matches!(
        redirect_with_query,
        Some(SamePortAdminMatch::RedirectTrailingSlash(ref target))
            if target == &format!("{entry_path}/?tab=policies")
    ));
    let non_slash_suffix = format!("{entry_path}extra");
    assert!(match_same_port_admin(&runtime, &non_slash_suffix, None).is_none());

    let rate_res = session_rate_limited_response(42);
    assert_eq!(rate_res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rate_res
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("42")
    );
    Ok(())
}

#[test]
fn multi_tier_cdn_real_ip_header_and_scheme_enforce_external_trusted_proxy_boundaries() -> TestResult
{
    // 1. Config validation rejects reserved/empty `real_ip_header` and accepts CDN edge headers:
    for invalid_header in ["", "Host", "Cookie", "Authorization", "X-Forwarded-Proto"] {
        let bad_toml = format!("[server]\nreal_ip_header = \"{invalid_header}\"\n");
        assert!(
            SilkGateConfig::from_toml_str(&bad_toml).is_err(),
            "expected rejection for real_ip_header={invalid_header}"
        );
    }
    let mut cfg = SilkGateConfig::from_toml_str(
        "[server]\ntrusted_proxies = [\"127.0.0.1/32\", \"::1/128\"]\nreal_ip_header = \"Ali-CDN-Real-IP\"\n",
    )?;

    let loopback_peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
        terminated_tls: false,
    };

    // 2. Direct loopback (`curl http://127.0.0.1/` with zero proxy headers) does NOT false-alarm `missing_forwarded_proto`:
    let direct_loopback = resolve_client_identity(loopback_peer, &HeaderMap::new(), &cfg);
    assert_eq!(direct_loopback.client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(!direct_loopback.is_https);
    assert!(!direct_loopback.missing_forwarded_proto);

    // 3. Red Team: Bare local `127.0.0.1` Nginx with no external CDN CIDR trusted MUST reject forged
    //    `Ali-CDN-Real-IP: 66.249.66.1` and `X-Client-Scheme: https` from public client `198.51.100.10`:
    let mut spoof_via_local_nginx = HeaderMap::new();
    spoof_via_local_nginx.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.10"));
    spoof_via_local_nginx.insert("ali-cdn-real-ip", HeaderValue::from_static("66.249.66.1"));
    spoof_via_local_nginx.insert("x-client-scheme", HeaderValue::from_static("https"));
    let spoof_resolved = resolve_client_identity(loopback_peer, &spoof_via_local_nginx, &cfg);
    assert_eq!(
        spoof_resolved.client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert!(!spoof_resolved.is_https);
    assert!(spoof_resolved.missing_forwarded_proto);

    // 4. Blue Team (1-Hop): Trusting Alibaba Cloud CDN L2 CIDR (`59.83.224.0/20`) extracts outer visitor IP
    //    from `Ali-CDN-Real-IP` (bypassing unpublished L1 POP `222.73.112.10` in XFF) and `X-Client-Scheme: https`:
    cfg.server.trusted_proxies.push("59.83.224.0/20".parse()?);
    let aliyun_l2_peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(59, 83, 224, 41)), 44210),
        terminated_tls: false,
    };
    let mut aliyun_headers = HeaderMap::new();
    aliyun_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("203.0.113.88, 222.73.112.10"),
    );
    aliyun_headers.insert("ali-cdn-real-ip", HeaderValue::from_static("203.0.113.88"));
    aliyun_headers.insert("x-client-scheme", HeaderValue::from_static("https"));
    let aliyun_1hop = resolve_client_identity(aliyun_l2_peer, &aliyun_headers, &cfg);
    assert_eq!(
        aliyun_1hop.client_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
    );
    assert!(aliyun_1hop.is_https);
    assert!(!aliyun_1hop.missing_forwarded_proto);

    // 5. Blue Team (2-Hop `Alibaba Cloud CDN L2 -> Host Nginx 127.0.0.1 -> SilkGate`):
    let mut aliyun_2hop_headers = HeaderMap::new();
    aliyun_2hop_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("203.0.113.88, 222.73.112.10, 59.83.224.41"),
    );
    aliyun_2hop_headers.insert("ali-cdn-real-ip", HeaderValue::from_static("203.0.113.88"));
    aliyun_2hop_headers.insert(
        "cloudfront-forwarded-proto",
        HeaderValue::from_static("https"),
    );
    let aliyun_2hop = resolve_client_identity(loopback_peer, &aliyun_2hop_headers, &cfg);
    assert_eq!(
        aliyun_2hop.client_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))
    );
    assert!(aliyun_2hop.is_https);
    assert!(!aliyun_2hop.missing_forwarded_proto);

    // 6. Red Team (2-Hop Direct-Origin Bypass): Attacker `198.51.100.99` hits Host Nginx directly,
    //    prepending `59.83.224.41` in XFF and forging `Ali-CDN-Real-IP: 66.249.66.1`:
    let mut bypass_2hop_headers = HeaderMap::new();
    bypass_2hop_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("66.249.66.1, 59.83.224.41, 198.51.100.99"),
    );
    bypass_2hop_headers.insert("ali-cdn-real-ip", HeaderValue::from_static("66.249.66.1"));
    let bypass_2hop = resolve_client_identity(loopback_peer, &bypass_2hop_headers, &cfg);
    assert_eq!(
        bypass_2hop.client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))
    );

    Ok(())
}
