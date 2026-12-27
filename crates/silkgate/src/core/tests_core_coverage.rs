//! Targeted unit tests raising `core::{bot_feeds, cookie_domain, challenge, challenge_token}` above 95% line coverage.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use silkgate_proto::GateLevel;

use super::bot_feeds::{
    FeedParseError, MAX_PREFIXES_PER_FEED, RemoteFeedTarget, SortedIpSet,
    is_safe_remote_public_prefix, parse_and_validate_cidr_feed,
};
use super::bots::VerifiedCrawlerIdentity;
use super::challenge::{
    ChallengeEngine, ChallengeForensicDetail, ChallengeOutcome, ChallengeRejectReason,
    ChallengeSubmission, ChallengeVerifyContext, SubnetRateLimiter,
};
use super::challenge_token::{ChallengeSealInput, open_challenge_token, seal_challenge_token};
use super::cookie::{
    CanonicalSubnet, CookieVerifyParams, MAX_VERIFIED_COOKIE_TICKETS, ProtocolProfileHash,
    VerifiedCookieCache, canonicalize_cookie_domain, mint_pass_cookie, resolve_cookie_domain,
    verify_pass_cookie,
};
use super::diagnostics::{
    ProxyTopologyDiagnostics, UntrustedPeerObservation, is_private_or_internal_proxy_ip,
};
use super::epoch_cache::HourlyEpochCache;
use super::secret::MasterSecret;

#[test]
fn remote_feed_targets_sorted_ip_set_and_anti_poisoning_parser_cover_all_formats_and_guards() {
    let all_targets = [
        (RemoteFeedTarget::OaiSearchBot, "oai_search_bot"),
        (RemoteFeedTarget::PerplexityBot, "perplexity_bot"),
        (RemoteFeedTarget::DuckDuckBot, "duck_duck_bot"),
        (RemoteFeedTarget::Googlebot, "googlebot"),
        (RemoteFeedTarget::Bingbot, "bingbot"),
        (RemoteFeedTarget::Applebot, "applebot"),
        (RemoteFeedTarget::VerifiedBots, "verified_bots"),
    ];
    for (target, expected_name) in all_targets {
        assert_eq!(target.as_str(), expected_name);
        assert!(
            RemoteFeedTarget::VerifiedBots.matches_identity(VerifiedCrawlerIdentity::Googlebot)
        );
    }
    assert!(RemoteFeedTarget::OaiSearchBot.matches_identity(VerifiedCrawlerIdentity::OaiSearchBot));
    assert!(!RemoteFeedTarget::OaiSearchBot.matches_identity(VerifiedCrawlerIdentity::Googlebot));
    assert!(
        RemoteFeedTarget::PerplexityBot.matches_identity(VerifiedCrawlerIdentity::PerplexityBot)
    );
    assert!(RemoteFeedTarget::DuckDuckBot.matches_identity(VerifiedCrawlerIdentity::DuckDuckBot));
    assert!(RemoteFeedTarget::DuckDuckBot.matches_identity(VerifiedCrawlerIdentity::DuckAssistBot));
    assert!(RemoteFeedTarget::Googlebot.matches_identity(VerifiedCrawlerIdentity::Googlebot));
    assert!(RemoteFeedTarget::Bingbot.matches_identity(VerifiedCrawlerIdentity::Bingbot));
    assert!(RemoteFeedTarget::Applebot.matches_identity(VerifiedCrawlerIdentity::Applebot));

    // Coalescing IPv4 + IPv6 intervals and IPv4-mapped IPv6 membership lookup:
    let nets: Vec<IpNet> = [
        "198.51.100.0/25",
        "198.51.100.128/25",
        "2001:db8:100::/49",
        "2001:db8:100:8000::/49",
    ]
    .into_iter()
    .filter_map(|raw| IpNet::from_str(raw).ok())
    .collect();
    let set = SortedIpSet::from_nets(nets);
    assert_eq!(set.interval_count(), 2);
    let mapped_v6 = Ipv4Addr::new(198, 51, 100, 200).to_ipv6_mapped();
    assert!(set.contains(IpAddr::V6(mapped_v6)));
    assert!(set.contains(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0x0100, 0x9000, 0, 0, 0, 1
    ))));
    assert!(!set.contains(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0x0200, 0, 0, 0, 0, 1
    ))));

    // Feed parser error & multi-format matrix:
    assert_eq!(
        parse_and_validate_cidr_feed(&[0xFF, 0xFE]),
        Err(FeedParseError::InvalidUtf8)
    );
    assert_eq!(
        parse_and_validate_cidr_feed(b"   \n  "),
        Err(FeedParseError::EmptyOrMalformed)
    );
    assert_eq!(
        parse_and_validate_cidr_feed(b"# comment only\n   # second comment"),
        Err(FeedParseError::EmptyOrMalformed)
    );
    assert_eq!(
        parse_and_validate_cidr_feed(b"{\"prefixes\":[]}"),
        Err(FeedParseError::EmptyOrMalformed)
    );
    assert_eq!(
        parse_and_validate_cidr_feed(b"{malformed"),
        Err(FeedParseError::EmptyOrMalformed)
    );
    assert_eq!(
        parse_and_validate_cidr_feed(b"[malformed"),
        Err(FeedParseError::EmptyOrMalformed)
    );

    let rich_json = br#"{
        "prefixes": [
            {"ipv4Prefix": "198.51.100.0/24"},
            {"ipv6Prefix": "2001:db8::/32"},
            {"ip_prefix": "203.0.113.7"}
        ],
        "ipv4_prefixes": [{"ipv4_prefix": "192.0.2.0/24"}],
        "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:abcd::1"}],
        "ip_ranges": ["198.51.100.55"],
        "cidrs": ["  ", "203.0.113.0/24"]
    }"#;
    let parsed_rich = parse_and_validate_cidr_feed(rich_json);
    assert!(parsed_rich.is_ok_and(|list| list.len() == 7));

    let array_json = br#"["198.51.100.0/24", "2001:db8::/32"]"#;
    assert!(parse_and_validate_cidr_feed(array_json).is_ok_and(|list| list.len() == 2));

    let mut oversized_lines = String::new();
    for idx in 0..=MAX_PREFIXES_PER_FEED {
        let third = (idx / 256) & 0xFF;
        let fourth = idx & 0xFF;
        let _ = writeln!(oversized_lines, "198.18.{third}.{fourth}/32");
    }
    assert_eq!(
        parse_and_validate_cidr_feed(oversized_lines.as_bytes()),
        Err(FeedParseError::TooManyPrefixes)
    );

    // Every unsafe remote prefix family must be rejected:
    for unsafe_cidr in [
        "8.0.0.0/8",
        "10.0.0.0/16",
        "127.0.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/16",
        "0.1.0.0/16",
        "240.0.0.0/16",
        "224.0.0.0/16",
        "2001:db8::/16",
        "::1/128",
        "::/128",
        "ff00::/24",
        "fc00::/24",
        "fe80::/24",
        "::ffff:8.8.8.8/128",
    ] {
        let net = IpNet::from_str(unsafe_cidr);
        assert!(net.is_ok_and(|parsed| !is_safe_remote_public_prefix(&parsed)));
        let feed_doc = format!("[\"{unsafe_cidr}\"]");
        assert!(matches!(
            parse_and_validate_cidr_feed(feed_doc.as_bytes()),
            Err(FeedParseError::UnsafePrefix(_))
        ));
    }
}

#[test]
fn cookie_domain_rfc6265_validation_and_verified_cookie_cache_eviction_cover_all_branches() {
    for invalid_domain in [
        "",
        ".",
        "..example.com",
        "example.com.",
        "127.0.0.1",
        "2001:db8::1",
        "[::1]",
        "localhost",
        "com",
        "-bad.example.com",
        "bad-.example.com",
        "bad_char.example.com",
        "example..com",
        "example.123",
    ] {
        assert!(
            canonicalize_cookie_domain(invalid_domain).is_err(),
            "expected domain `{invalid_domain}` to be rejected"
        );
    }

    let overlong_label = format!("{}.com", "a".repeat(64));
    assert!(canonicalize_cookie_domain(&overlong_label).is_err());
    let overlong_total = format!(
        "{}.{}.{}.{}.{}.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60),
        "e".repeat(60)
    );
    assert!(canonicalize_cookie_domain(&overlong_total).is_err());

    assert_eq!(
        canonicalize_cookie_domain(" .App.Example.COM "),
        Ok(String::from("app.example.com"))
    );
    assert_eq!(
        resolve_cookie_domain(Some(".example.com"), Some("Example.com:8443")),
        Some(String::from("example.com"))
    );
    assert_eq!(
        resolve_cookie_domain(Some("example.com"), Some("api.v2.example.com.")),
        Some(String::from("example.com"))
    );
    assert_eq!(
        resolve_cookie_domain(Some("example.com"), Some("notexample.com")),
        None
    );
    assert_eq!(
        resolve_cookie_domain(Some("example.com"), Some("api.example.com:badport")),
        None
    );
    assert_eq!(
        resolve_cookie_domain(Some("example.com"), Some("[::1]:8080")),
        None
    );
    assert_eq!(resolve_cookie_domain(Some("example.com"), Some("")), None);
    assert_eq!(
        resolve_cookie_domain(Some("example.com"), Some("bad_host.example.com")),
        None
    );

    // `VerifiedCookieCache` default, len, is_empty, and hard capacity eviction:
    let cache = VerifiedCookieCache::default();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);

    let master = MasterSecret::from_bytes([0x5A; 32]);
    let proto_hash = ProtocolProfileHash::from_bytes([0x11; 16]);
    for idx in 0..(MAX_VERIFIED_COOKIE_TICKETS + 8) {
        let issued = 1_700_000_000_u64 + (idx as u64);
        let token = mint_pass_cookie(&master, issued, 3_600, idx as u64 + 1, proto_hash);
        let verdict = verify_pass_cookie(
            &master,
            &token,
            CookieVerifyParams {
                now_unix: issued + 1,
                ttl_secs: 3_600,
                spa_grace_secs: 60,
                proto_hash,
            },
            Some(&cache),
        );
        assert!(matches!(
            verdict,
            super::cookie::CookieVerdict::Valid { .. }
        ));
    }
    assert!(!cache.is_empty());
    assert!(cache.len() <= MAX_VERIFIED_COOKIE_TICKETS);
}

#[test]
fn challenge_forensic_codes_token_epoch_edges_and_rate_limiter_cover_all_branches() {
    let all_details = [
        ChallengeForensicDetail::VerifyRateLimited,
        ChallengeForensicDetail::MalformedSubmission,
        ChallengeForensicDetail::TokenInvalidOrTlsMismatch,
        ChallengeForensicDetail::TokenExpired,
        ChallengeForensicDetail::NonceReplayed,
        ChallengeForensicDetail::VmProofInvalid,
        ChallengeForensicDetail::TlsUaContradiction,
        ChallengeForensicDetail::AutomationWebdriver,
        ChallengeForensicDetail::WorkerEnvMismatch,
        ChallengeForensicDetail::WorkerUnavailable,
        ChallengeForensicDetail::SoftwareWebglGpu,
        ChallengeForensicDetail::WebglShaderMismatch,
        ChallengeForensicDetail::CdpDevtoolsAttached,
        ChallengeForensicDetail::LayoutGeometryAnomaly,
        ChallengeForensicDetail::CheckboxTelemetryMissing,
        ChallengeForensicDetail::CheckboxPowInvalid,
        ChallengeForensicDetail::UntrustedSyntheticEvent,
        ChallengeForensicDetail::TimingBoundsAnomaly,
        ChallengeForensicDetail::KinematicsDeadCenterOrLinear,
        ChallengeForensicDetail::TrajectoryReplayed,
    ];
    for detail in all_details {
        assert_ne!(detail.as_str(), "");
    }

    let limiter = SubnetRateLimiter::default();
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    assert!(!limiter.check_and_increment(subnet, 1_000, 0));
    assert!(limiter.check_and_increment(subnet, 1_000, 1));
    assert!(!limiter.check_and_increment(subnet, 1_000, 1));
    assert!(limiter.check_and_increment(subnet, 1_061, 1));

    // Challenge token epoch rollover (`hour_diff == 1`, `hour_diff == 255`, and stale `hour_diff == 5`):
    let master = MasterSecret::from_bytes([0x3C; 32]);
    let proto_hash = ProtocolProfileHash::from_bytes([0x22; 16]);
    let base_hour = 500_u64;
    let base_ms = base_hour * 3_600 * 1_000 + 3_595_000;
    let sealed = seal_challenge_token(
        &master,
        ChallengeSealInput {
            epoch_hour: base_hour,
            nonce: 777,
            stream_mask_key: 888,
            issued_at_ms: base_ms,
            level: GateLevel::Checkbox,
            proto_hash,
        },
    );
    // Verified in next hour (`hour_diff == 1`):
    let next_hour_ms = (base_hour + 1) * 3_600 * 1_000 + 1_000;
    assert!(open_challenge_token(&master, &sealed, next_hour_ms, proto_hash).is_some());
    // Verified 1 hour earlier (`hour_diff == 255` clock skew):
    let prev_hour_ms = (base_hour - 1) * 3_600 * 1_000 + 1_000;
    assert!(open_challenge_token(&master, &sealed, prev_hour_ms, proto_hash).is_some());
    // Stale 5 hours later (`hour_diff == 5`) -> `None`:
    let stale_ms = (base_hour + 5) * 3_600 * 1_000;
    assert!(open_challenge_token(&master, &sealed, stale_ms, proto_hash).is_none());

    // `ChallengeEngine::default()`, `GateLevel::Exempt` coercion to `Silent`, and future `issued_at_ms > now_ms` rejection:
    let engine = ChallengeEngine::default();
    let issued_exempt = engine.issue_challenge(&master, 100_000, GateLevel::Exempt, proto_hash);
    assert_eq!(issued_exempt.required_level, GateLevel::Silent);
    let outcome = engine.verify_submission(
        &master,
        &ChallengeSubmission {
            challenge_token: issued_exempt.challenge_token,
            sealed_proof: [0_u8; 64],
        },
        ChallengeVerifyContext {
            now_ms: 99_000,
            proto_hash,
            client_subnet: subnet,
            verify_rpm_limit: 0,
            tls_contradiction: false,
        },
    );
    assert_eq!(
        outcome,
        ChallengeOutcome::Rejected(ChallengeRejectReason::ExpiredToken)
    );
}

#[test]
fn cookie_crypto_helpers_and_gearbox_types_cover_remaining_branches() {
    use super::cookie::{
        CookieRejectReason, CookieVerdict, derive_epoch_key, derive_hourly_vm_seed,
        mint_pass_cookie_with_salt,
    };
    use super::gearbox::{AutoGearbox, GearboxGear, GearboxSensitivity};

    let master = MasterSecret::from_bytes([0x99; 32]);
    assert_eq!(derive_epoch_key(&master, 42).len(), 32);
    assert_ne!(derive_hourly_vm_seed(&master, 42), 0);

    let v6_subnet = CanonicalSubnet::from_ip(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0x1234, 0, 0, 0, 0, 1,
    )));
    let mapped_subnet =
        CanonicalSubnet::from_ip(IpAddr::V6(Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped()));
    assert_eq!(
        mapped_subnet,
        CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    let proto_v6 = ProtocolProfileHash::compute(&[b"h2", b"chrome"], Some(v6_subnet));
    let proto_v4 = ProtocolProfileHash::compute(&[b"h2", b"chrome"], Some(mapped_subnet));
    assert_ne!(proto_v6, proto_v4);

    let cache = VerifiedCookieCache::new();
    let deterministic =
        mint_pass_cookie_with_salt(&master, 10_000, 100, 0x7777, proto_v6, [0xAA; 16]);
    // First verification populates `cache`, second hits `lookup_verified_ticket`, third hits `SpaExpiredGrace`,
    // fourth with mismatched `proto_v4` hits `ProtocolOrCryptoMismatch` while `cache` is active:
    assert!(matches!(
        verify_pass_cookie(
            &master,
            &deterministic,
            CookieVerifyParams {
                now_unix: 10_010,
                ttl_secs: 100,
                spa_grace_secs: 30,
                proto_hash: proto_v6,
            },
            Some(&cache),
        ),
        CookieVerdict::Valid { .. }
    ));
    assert!(matches!(
        verify_pass_cookie(
            &master,
            &deterministic,
            CookieVerifyParams {
                now_unix: 10_060,
                ttl_secs: 100,
                spa_grace_secs: 30,
                proto_hash: proto_v6,
            },
            Some(&cache),
        ),
        CookieVerdict::Valid {
            should_renew: true,
            ..
        }
    ));
    assert!(matches!(
        verify_pass_cookie(
            &master,
            &deterministic,
            CookieVerifyParams {
                now_unix: 10_115,
                ttl_secs: 100,
                spa_grace_secs: 30,
                proto_hash: proto_v6,
            },
            Some(&cache),
        ),
        CookieVerdict::SpaExpiredGrace { .. }
    ));
    assert_eq!(
        verify_pass_cookie(
            &master,
            &deterministic,
            CookieVerifyParams {
                now_unix: 10_010,
                ttl_secs: 100,
                spa_grace_secs: 30,
                proto_hash: proto_v4,
            },
            Some(&cache),
        ),
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );

    // `GearboxSensitivity` string mapping & `AutoGearbox` transitions across `Relaxed` and `Strict`:
    assert_eq!(GearboxSensitivity::Relaxed.as_str(), "relaxed");
    assert_eq!(GearboxSensitivity::Balanced.as_str(), "balanced");
    assert_eq!(GearboxSensitivity::Strict.as_str(), "strict");
    let gearbox = AutoGearbox::default();
    for (idx, sens) in [
        GearboxSensitivity::Relaxed,
        GearboxSensitivity::Strict,
        GearboxSensitivity::Balanced,
    ]
    .into_iter()
    .enumerate()
    {
        let sec = 1_000 + (idx as u64) * 5;
        assert_eq!(gearbox.effective_gear(true, sens, sec), GearboxGear::Normal);
        for _ in 0..12 {
            gearbox.record_origin_sample(sec, 30_000, false);
        }
        gearbox.maybe_advance_tick(sec + 2);
    }
}

#[test]
fn challenge_physics_and_silent_escalation_cover_remaining_branches() {
    use silkgate_proto::wire::{
        CheckboxIntegrityFlags, CheckboxTelemetry, InputKind, ProbeFlags, SealedProbeTelemetry,
    };

    use super::challenge_physics::{diagnose_silent_escalation, is_modality_kinematics_valid};

    let base_cb = CheckboxTelemetry {
        reaction_ms: 240,
        hold_ms: 35,
        hit_x_permille: 350,
        hit_y_permille: 450,
        coalesced_count: 0,
        approach_decel_score: 0,
        path_jitter_score: 0,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 1,
        input_kind: InputKind::Mouse,
        trajectory_hash: 99,
    };
    assert!(is_modality_kinematics_valid(base_cb));
    assert!(!is_modality_kinematics_valid(CheckboxTelemetry {
        hit_x_permille: 1_500,
        ..base_cb
    }));
    assert!(!is_modality_kinematics_valid(CheckboxTelemetry {
        input_kind: InputKind::Touch,
        hold_ms: 6,
        hit_x_permille: 500,
        hit_y_permille: 500,
        ..base_cb
    }));
    assert!(is_modality_kinematics_valid(CheckboxTelemetry {
        input_kind: InputKind::Keyboard,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE
            | CheckboxIntegrityFlags::ASSISTIVE_TECH_CLICK,
        reaction_ms: 210,
        ..base_cb
    }));

    let clean_probe = SealedProbeTelemetry {
        probe_flags: 0,
        worker_xor_digest: 0,
        webgl_renderer_hash: 0x1234,
        webgl_float_packed: u32::from_be_bytes([3, 127, 127, 23]),
        layout_w1_milli_px: 12_500,
        layout_w2_milli_px: 25_000,
        checkbox: None,
        vm_tag: 0,
    };
    assert_eq!(diagnose_silent_escalation(&clean_probe, false), None);
    assert_eq!(
        diagnose_silent_escalation(&clean_probe, true),
        Some(ChallengeForensicDetail::TlsUaContradiction)
    );
    assert_eq!(
        diagnose_silent_escalation(
            &SealedProbeTelemetry {
                probe_flags: ProbeFlags::CDP_SIDE_CHANNEL,
                ..clean_probe
            },
            false
        ),
        Some(ChallengeForensicDetail::CdpDevtoolsAttached)
    );
    assert_eq!(
        diagnose_silent_escalation(
            &SealedProbeTelemetry {
                probe_flags: 0x0080,
                ..clean_probe
            },
            false
        ),
        Some(ChallengeForensicDetail::AutomationWebdriver)
    );
    assert_eq!(
        diagnose_silent_escalation(
            &SealedProbeTelemetry {
                webgl_renderer_hash: 0,
                ..clean_probe
            },
            false
        ),
        Some(ChallengeForensicDetail::SoftwareWebglGpu)
    );
    assert_eq!(
        diagnose_silent_escalation(
            &SealedProbeTelemetry {
                webgl_float_packed: u32::from_be_bytes([3, 127, 127, 4]),
                ..clean_probe
            },
            false
        ),
        Some(ChallengeForensicDetail::WebglShaderMismatch)
    );
}

#[test]
fn epoch_cache_debug_and_proxy_diagnostics_cover_ipv6_and_forwarded_proto_recovery() {
    let cache = HourlyEpochCache::default();
    let debug_text = cache.with_epoch(&[0x42; 32], 19, |derived| format!("{derived:?}"));
    assert!(debug_text.contains("HourlyEpochDerived"));
    assert!(debug_text.contains("19"));

    let diag = ProxyTopologyDiagnostics::new();
    let private_v6 = IpAddr::V6(Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1));
    diag.observe_untrusted_peer(UntrustedPeerObservation::PrivateProxyWithHeaders(
        private_v6,
    ));
    diag.observe_present_forwarded_proto();
    diag.observe_missing_forwarded_proto();
    assert_eq!(diag.snapshot().missing_forwarded_proto_hits, 1);
    assert_eq!(diag.snapshot().untrusted_private_proxy_ip, Some(private_v6));

    diag.observe_present_forwarded_proto();
    assert_eq!(diag.snapshot().missing_forwarded_proto_hits, 0);

    for internal_ip in [
        IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(100, 64, 1, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(169, 254, 1, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    ] {
        assert!(is_private_or_internal_proxy_ip(internal_ip));
    }
    for public_ip in [
        IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ] {
        assert!(!is_private_or_internal_proxy_ip(public_ip));
    }
}
