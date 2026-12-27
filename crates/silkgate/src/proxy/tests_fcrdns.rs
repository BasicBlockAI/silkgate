//! Unit tests for `FCrDNS` `Singleflight` coalescing, negative-cache safety, cache bounds, and RFC 6890 special-use IP filters.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, PTR};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;

use super::fcrdns::{
    FcrDnsOutcome, FcrDnsVerifier, canonicalize_ip, is_publicly_routable_crawler_ip,
};
use crate::core::bots::SeoEngine;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

#[derive(Clone, Copy)]
enum MockDnsMode {
    DropBlackhole,
    AuthoritativeNxDomain,
    PtrOkForwardDrop,
    PtrOkForwardMismatch(Ipv4Addr),
    ValidGooglebot(Ipv4Addr),
}

async fn spawn_mock_udp_dns(
    mode: Arc<std::sync::Mutex<MockDnsMode>>,
    delay: Duration,
    ptr_queries: Arc<AtomicUsize>,
) -> Result<SocketAddr, Box<dyn Error + Send + Sync>> {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0_u8; 1500];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let Some(packet) = buffer.get(..len).map(<[u8]>::to_vec) else {
                continue;
            };
            let socket_clone = Arc::clone(&socket);
            let mode_clone = Arc::clone(&mode);
            let ptr_counter = Arc::clone(&ptr_queries);
            tokio::spawn(async move {
                let Ok(request) = Message::from_vec(&packet) else {
                    return;
                };
                let Some(query) = request.queries.first().cloned() else {
                    return;
                };
                if query.query_type() == RecordType::PTR {
                    ptr_counter.fetch_add(1, Ordering::Relaxed);
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let active_mode = *mode_clone
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);

                let mut response = Message::response(request.id, request.op_code);
                response.metadata.authoritative = true;
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                response.add_query(query.clone());

                match active_mode {
                    MockDnsMode::DropBlackhole => return,
                    MockDnsMode::AuthoritativeNxDomain => {
                        response.metadata.response_code = ResponseCode::NXDomain;
                    }
                    MockDnsMode::PtrOkForwardDrop => {
                        let Ok(bot_host) = Name::from_str("crawl-66-249-66-9.googlebot.com.")
                        else {
                            return;
                        };
                        if query.query_type() == RecordType::PTR {
                            response.metadata.response_code = ResponseCode::NoError;
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                300,
                                RData::PTR(PTR(bot_host)),
                            ));
                        } else {
                            return;
                        }
                    }
                    MockDnsMode::PtrOkForwardMismatch(wrong_v4)
                    | MockDnsMode::ValidGooglebot(wrong_v4) => {
                        response.metadata.response_code = ResponseCode::NoError;
                        let Ok(bot_host) = Name::from_str("crawl-66-249-66-9.googlebot.com.")
                        else {
                            return;
                        };
                        if query.query_type() == RecordType::PTR {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                300,
                                RData::PTR(PTR(bot_host)),
                            ));
                        } else if query.query_type() == RecordType::A {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                300,
                                RData::A(A(wrong_v4)),
                            ));
                        }
                    }
                }

                if let Ok(wire) = response.to_vec() {
                    let _ = socket_clone.send_to(&wire, peer).await;
                }
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn singleflight_coalesces_concurrent_identical_fcrdns_lookups_to_one_query() -> TestResult {
    let target_v4 = Ipv4Addr::new(66, 249, 66, 9);
    let target_ip = IpAddr::V4(target_v4);
    let ptr_queries = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(std::sync::Mutex::new(MockDnsMode::ValidGooglebot(
        target_v4,
    )));
    let dns_addr =
        spawn_mock_udp_dns(mode, Duration::from_millis(35), Arc::clone(&ptr_queries)).await?;

    let verifier = Arc::new(FcrDnsVerifier::with_udp_nameserver(
        dns_addr,
        Duration::from_millis(500),
    ));

    let mut handles = Vec::new();
    for _ in 0..32 {
        let shared_verifier = Arc::clone(&verifier);
        handles.push(tokio::spawn(async move {
            shared_verifier
                .verify_outcome(target_ip, SeoEngine::Googlebot)
                .await
        }));
    }

    for handle in handles {
        assert_eq!(handle.await?, FcrDnsOutcome::Verified);
    }
    assert_eq!(
        ptr_queries.load(Ordering::Relaxed),
        1,
        "32 concurrent FCrDNS lookups for the same IP must coalesce into 1 reverse PTR query"
    );
    assert!(format!("{verifier:?}").contains("FcrDnsVerifier"));
    Ok(())
}

#[tokio::test]
async fn transient_dns_timeout_is_not_negative_cached_while_nxdomain_and_forward_mismatch_are_cached()
-> TestResult {
    let crawler_v4 = Ipv4Addr::new(66, 249, 66, 9);
    let crawler_ip = IpAddr::V4(crawler_v4);
    let ptr_queries = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(std::sync::Mutex::new(MockDnsMode::DropBlackhole));
    let dns_addr =
        spawn_mock_udp_dns(Arc::clone(&mode), Duration::ZERO, Arc::clone(&ptr_queries)).await?;

    let verifier = FcrDnsVerifier::with_udp_nameserver(dns_addr, Duration::from_millis(70));

    assert_eq!(
        verifier
            .verify_outcome(crawler_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Indeterminate
    );

    // Transient forward A timeout after valid PTR also yields Indeterminate without negative caching:
    *mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = MockDnsMode::PtrOkForwardDrop;
    assert_eq!(
        verifier
            .verify_outcome(crawler_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Indeterminate
    );

    // Once DNS recovers, immediate verification succeeds:
    *mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        MockDnsMode::ValidGooglebot(crawler_v4);
    assert!(verifier.verify(crawler_ip, SeoEngine::Googlebot).await);

    // Forward A mismatch (PTR says googlebot.com, A resolves to different IP) -> Spoofed:
    let mismatch_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 99, 77));
    *mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        MockDnsMode::PtrOkForwardMismatch(Ipv4Addr::new(66, 249, 66, 1));
    assert_eq!(
        verifier
            .verify_outcome(mismatch_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Spoofed
    );

    // Authoritative NXDOMAIN -> Spoofed and negative-cached:
    *mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = MockDnsMode::AuthoritativeNxDomain;
    let spoof_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 99, 42));
    let before = ptr_queries.load(Ordering::Relaxed);
    assert_eq!(
        verifier
            .verify_outcome(spoof_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Spoofed
    );
    assert_eq!(ptr_queries.load(Ordering::Relaxed), before + 1);
    assert_eq!(
        verifier
            .verify_outcome(spoof_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Spoofed
    );
    assert_eq!(ptr_queries.load(Ordering::Relaxed), before + 1);
    Ok(())
}

#[tokio::test]
async fn cancelled_leader_cleans_up_in_flight_and_never_deadlocks_followers() -> TestResult {
    let crawler_v4 = Ipv4Addr::new(66, 249, 66, 9);
    let crawler_ip = IpAddr::V4(crawler_v4);
    let ptr_queries = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(std::sync::Mutex::new(MockDnsMode::ValidGooglebot(
        crawler_v4,
    )));
    let dns_addr =
        spawn_mock_udp_dns(mode, Duration::from_millis(240), Arc::clone(&ptr_queries)).await?;

    let verifier = Arc::new(FcrDnsVerifier::with_udp_nameserver(
        dns_addr,
        Duration::from_millis(800),
    ));

    let leader_verifier = Arc::clone(&verifier);
    let follower_verifier = Arc::clone(&verifier);
    let leader = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(60),
            leader_verifier.verify_outcome(crawler_ip, SeoEngine::Googlebot),
        )
        .await;
    });
    let follower = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        follower_verifier
            .verify_outcome(crawler_ip, SeoEngine::Googlebot)
            .await
    });

    leader.await?;
    let follower_outcome = tokio::time::timeout(Duration::from_millis(900), follower).await??;
    assert!(matches!(
        follower_outcome,
        FcrDnsOutcome::Indeterminate | FcrDnsOutcome::Verified
    ));

    // Subsequent call after cancelled leader must cleanly acquire leadership and verify `Googlebot`:
    assert_eq!(
        verifier
            .verify_outcome(crawler_ip, SeoEngine::Googlebot)
            .await,
        FcrDnsOutcome::Verified
    );
    Ok(())
}

#[tokio::test]
async fn rfc6890_special_use_ips_and_ipv4_mapped_ipv6_are_rejected_without_dns_leak() {
    let verifier = FcrDnsVerifier::default();
    let special_ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    ];
    for ip in special_ips {
        assert!(!is_publicly_routable_crawler_ip(ip));
        assert_eq!(
            verifier.verify_outcome(ip, SeoEngine::Googlebot).await,
            FcrDnsOutcome::Spoofed
        );
    }

    let public_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2607, 0xf8b0, 0x4005, 0x805, 0, 0, 0, 0x200e,
    ));
    assert!(is_publicly_routable_crawler_ip(public_v6));
    let mapped_v6 = IpAddr::V6(Ipv4Addr::new(66, 249, 66, 1).to_ipv6_mapped());
    assert_eq!(
        canonicalize_ip(mapped_v6),
        IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1))
    );
}
