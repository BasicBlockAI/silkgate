//! Unit tests (positive and negative) for protocol exemptions, 5-category crawler verification, scoped rate caps, and 60s rolling metrics.

use std::net::{IpAddr, Ipv4Addr};

use silkgate_proto::BotAction;

use super::bot_policy::{BotPolicyAction, BotsConfig};
use super::bots::{
    CrawlerKind, InitialBotClassification, MAX_FCRDNS_PTR_CANDIDATES, ProtocolExemptionRequest,
    SeoEngine, VerifiedCrawlerIdentity, canonicalize_policy_path, classify_user_agent,
    has_exempt_static_extension, is_rfc_protocol_handshake, resolve_verified_crawler_disposition,
};
use super::challenge::SubnetRateLimiter;
use super::cookie::CanonicalSubnet;
use super::metrics::{GatewayMetrics, INTERCEPT_RING_CAPACITY, InterceptEvent};

fn plain_req<'a>(
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    content_type: Option<&'a str>,
) -> ProtocolExemptionRequest<'a> {
    ProtocolExemptionRequest {
        method,
        path,
        query,
        content_type,
        origin: None,
        access_control_request_method: None,
    }
}

#[test]
fn rfc_protocol_handshakes_static_extensions_and_fcrdns_crawler_classification() {
    assert!(is_rfc_protocol_handshake(plain_req(
        "GET",
        "/robots.txt",
        None,
        None
    )));
    assert!(is_rfc_protocol_handshake(plain_req(
        "GET",
        "/.well-known/security.txt",
        None,
        None
    )));
    assert!(has_exempt_static_extension("/assets/app.woff2"));
    assert!(is_rfc_protocol_handshake(plain_req(
        "GET",
        "/org/repo.git/info/refs",
        Some("service=git-upload-pack"),
        None
    )));
    assert!(!is_rfc_protocol_handshake(plain_req(
        "GET",
        "/api/v1/articles",
        None,
        None
    )));

    let cfg = BotsConfig::default();
    let limiter = SubnetRateLimiter::new();
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1)));

    assert_eq!(
        classify_user_agent("python-requests/2.32.0", &cfg, subnet, 100, &limiter),
        InitialBotClassification::RegularVisitor
    );

    assert_eq!(
        classify_user_agent(
            "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            &cfg,
            subnet,
            100,
            &limiter
        ),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiTraining,
            bot_name: "GPTBot",
            action: BotAction::Deny,
        }
    );
    assert_eq!(
        classify_user_agent("Cursor/0.48.0", &cfg, subnet, 100, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name: "Cursor",
            action: BotAction::Challenge,
        }
    );

    let mut opt_in_cfg = cfg.clone();
    opt_in_cfg.ai_coding = BotPolicyAction::Allow;
    opt_in_cfg.ai_coding_rpm = 2;
    assert_eq!(
        classify_user_agent("Cursor/0.48.0", &opt_in_cfg, subnet, 120, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name: "Cursor",
            action: BotAction::Allow,
        }
    );
    assert_eq!(
        classify_user_agent("Cursor/0.48.0", &opt_in_cfg, subnet, 121, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name: "Cursor",
            action: BotAction::Allow,
        }
    );
    assert_eq!(
        classify_user_agent("Cursor/0.48.0", &opt_in_cfg, subnet, 122, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name: "Cursor",
            action: BotAction::Challenge,
        }
    );

    assert_eq!(
        classify_user_agent("OAI-SearchBot/1.0", &cfg, subnet, 100, &limiter),
        InitialBotClassification::PendingIdentityVerification(
            VerifiedCrawlerIdentity::OaiSearchBot
        )
    );
    assert!(
        VerifiedCrawlerIdentity::OaiSearchBot
            .matches_known_cidr(IpAddr::V4(Ipv4Addr::new(20, 42, 10, 177)), &[])
    );
    assert!(
        !VerifiedCrawlerIdentity::OaiSearchBot
            .matches_known_cidr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), &[])
    );
    assert_eq!(
        resolve_verified_crawler_disposition(VerifiedCrawlerIdentity::OaiSearchBot, true, &cfg),
        (CrawlerKind::AiSearch, BotAction::Allow)
    );
    assert_eq!(
        resolve_verified_crawler_disposition(VerifiedCrawlerIdentity::OaiSearchBot, false, &cfg),
        (CrawlerKind::SpoofedSeo, BotAction::Deny)
    );

    assert_eq!(
        classify_user_agent(
            "Mozilla/5.0 (compatible; Googlebot/2.1)",
            &cfg,
            subnet,
            100,
            &limiter
        ),
        InitialBotClassification::PendingIdentityVerification(SeoEngine::Googlebot)
    );
    let real_ip = IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1));
    assert!(SeoEngine::Googlebot.verify_fcrdns_proof(
        real_ip,
        "crawl-66-249-66-1.googlebot.com.",
        &[real_ip],
    ));
    assert!(!SeoEngine::Googlebot.verify_fcrdns_proof(
        real_ip,
        "crawl.evilgooglebot.com.",
        &[real_ip],
    ));
    assert_eq!(
        resolve_verified_crawler_disposition(SeoEngine::Googlebot, false, &cfg),
        (CrawlerKind::SpoofedSeo, BotAction::Deny)
    );
}

#[test]
fn pure_protocol_exemptions_reject_site_filename_guesses_and_check_exact_git_tokens() {
    for static_asset_path in [
        "/site.webmanifest",
        "/app/manifest.webmanifest",
        "/favicon.ico",
        "/static/bundle.mjs",
        "/assets/php.js",
        "/assets/app.bundle.min.js;jsessionid=ABCDEF123456",
    ] {
        assert!(
            has_exempt_static_extension(static_asset_path),
            "expected static subresource extension match for {static_asset_path}"
        );
    }

    // Tomcat/Jetty matrix parameters, Apache/PHP PATH_INFO, mod_mime multi-extensions, and %00 tricks MUST NOT be exempted:
    for adversarial_path in [
        "/search;v=1.js",
        "/api/users;ext=.css",
        "/wp-login.php/logo.png",
        "/index.php/wp-json/wp/v2/users/avatar.js",
        "/cgi-bin/admin/theme.css",
        "/portal/login.jsp/banner.svg",
        "/uploads/shell.php.png",
        "/wp-login.php%00.png",
    ] {
        assert!(
            !has_exempt_static_extension(adversarial_path),
            "adversarial dynamic path `{adversarial_path}` must NEVER receive static exemption"
        );
    }

    assert_eq!(
        canonicalize_policy_path("/public/..;/admin/users"),
        "/admin/users"
    );
    assert_eq!(
        canonicalize_policy_path("/%61pi/pay;jsessionid=99"),
        "/api/pay"
    );
    assert_eq!(
        canonicalize_policy_path("//wp-admin//./../wp-login.php"),
        "/wp-login.php"
    );

    // Site-specific URL naming conventions MUST NOT be hardcoded into engine protocol bypasses:
    for site_convention_path in [
        "/rss.xml",
        "/feed.xml",
        "/atom.xml",
        "/index.xml",
        "/sitemap.xml",
        "/post-sitemap.xml",
        "/humans.txt",
        "/ads.txt",
        "/security.txt",
        "/manifest.json",
    ] {
        assert!(
            !is_rfc_protocol_handshake(plain_req("GET", site_convention_path, None, None)),
            "site-convention path `{site_convention_path}` must remain controlled by [[routes]], not hardcoded"
        );
        assert!(
            !has_exempt_static_extension(site_convention_path),
            "site-convention path `{site_convention_path}` must not match static media extensions"
        );
    }

    assert!(is_rfc_protocol_handshake(plain_req(
        "GET",
        "/org/repo.git/info/refs",
        Some("foo=1&service=git-upload-pack&bar=2"),
        None
    )));
    assert!(!is_rfc_protocol_handshake(plain_req(
        "GET",
        "/org/repo.git/info/refs",
        Some("foo=service=git-upload-pack-evil"),
        None
    )));
}

#[test]
fn metrics_ring_buffer_bounds_at_200_and_exports_prometheus() {
    let metrics = GatewayMetrics::new();
    metrics.inc_human_passed();
    metrics.record_crawler(CrawlerKind::AiTraining, BotAction::Deny);
    metrics.record_route_latency("/articles/rust", 4_200);

    for idx in 0..250_u64 {
        metrics.record_intercept(InterceptEvent {
            timestamp_unix: 1_760_000_000 + idx,
            client_ip: "198.51.100.7",
            host: "",
            method: "GET",
            path: "/api/scrape",
            user_agent: "GPTBot/1.2",
            category: "ai_training",
            reason: "ai_training_policy",
            action: "deny_403",
            network: None,
        });
    }

    let recent = metrics.recent_intercepts();
    assert_eq!(recent.len(), INTERCEPT_RING_CAPACITY);
    assert_eq!(recent.first().map(|r| r.id), Some(250));

    let snap = metrics.snapshot();
    assert_eq!(snap.recent_60s_passed, 1);
    assert_eq!(snap.recent_60s_intercepted, 1);

    let prom = metrics.render_prometheus();
    assert!(prom.contains("silkgate_requests_passed_total{kind=\"human\"} 1"));
    assert!(prom.contains("silkgate_rolling_60s_requests{outcome=\"passed\"} 1"));
    assert!(prom.contains("silkgate_rolling_60s_requests{outcome=\"intercepted\"} 1"));
    assert!(
        prom.contains(
            "silkgate_crawler_requests_total{category=\"ai_training\",action=\"deny\"} 1"
        )
    );
}

#[test]
fn crawler_matrix_covers_extended_training_bots_git_post_and_scoped_rate_isolation() {
    assert!(is_rfc_protocol_handshake(plain_req(
        "POST",
        "/team/repo.git/git-upload-pack",
        None,
        Some("application/x-git-upload-pack-request")
    )));
    assert!(!is_rfc_protocol_handshake(plain_req(
        "POST",
        "/team/repo.git/git-upload-pack",
        None,
        Some("application/json")
    )));

    let mut cfg = BotsConfig {
        social_preview_rpm: 1,
        ..BotsConfig::default()
    };
    if let Ok(net) = "198.51.100.0/24".parse() {
        cfg.verified_bot_cidrs.push(net);
    }
    let limiter = SubnetRateLimiter::new();
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)));

    for training_ua in [
        "Mozilla/5.0 (compatible; Google-Extended/1.0)",
        "Mozilla/5.0 (Applebot-Extended/0.1)",
    ] {
        assert_eq!(
            classify_user_agent(training_ua, &cfg, subnet, 500, &limiter),
            InitialBotClassification::Immediate {
                kind: CrawlerKind::AiTraining,
                bot_name: if training_ua.contains("Google") {
                    "Google-Extended"
                } else {
                    "Applebot-Extended"
                },
                action: BotAction::Deny,
            }
        );
    }

    assert_eq!(
        classify_user_agent("Slackbot-LinkExpanding 1.0", &cfg, subnet, 600, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::SocialPreview,
            bot_name: "Slackbot",
            action: BotAction::Allow,
        }
    );
    assert_eq!(
        classify_user_agent("Slackbot-LinkExpanding 1.0", &cfg, subnet, 601, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::SocialPreview,
            bot_name: "Slackbot",
            action: BotAction::Challenge,
        }
    );

    for (ua, expected_id, ptr_host) in [
        (
            "Mozilla/5.0 (compatible; bingbot/2.0)",
            VerifiedCrawlerIdentity::Bingbot,
            "msnbot-1-2-3-4.search.msn.com.",
        ),
        (
            "Baiduspider/2.0",
            VerifiedCrawlerIdentity::Baiduspider,
            "baiduspider-1.baidu.com.",
        ),
        (
            "Applebot/0.1",
            VerifiedCrawlerIdentity::Applebot,
            "17-58-101-1.applebot.apple.com.",
        ),
        (
            "YandexBot/3.0",
            VerifiedCrawlerIdentity::YandexBot,
            "spider-1.yandex.com.",
        ),
        (
            "DuckDuckBot/1.1",
            VerifiedCrawlerIdentity::DuckDuckBot,
            "crawler.duckduckgo.com.",
        ),
        (
            "PerplexityBot/1.0",
            VerifiedCrawlerIdentity::PerplexityBot,
            "bot.perplexity.ai.",
        ),
        (
            "DuckAssistBot/1.0",
            VerifiedCrawlerIdentity::DuckAssistBot,
            "assist.duckduckgo.com.",
        ),
    ] {
        assert_eq!(
            classify_user_agent(ua, &cfg, subnet, 600, &limiter),
            InitialBotClassification::PendingIdentityVerification(expected_id)
        );
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        assert!(expected_id.verify_fcrdns_proof(ip, ptr_host, &[ip]));
        assert!(!expected_id.verify_fcrdns_proof(ip, ptr_host, &[]));
        assert!(expected_id.matches_known_cidr(ip, &cfg.verified_bot_cidrs));
    }

    // Scoped rate-limiter isolation: exhausting `social_preview_rpm` MUST NOT starve `ai_coding_rpm`!
    let mut both_allow_cfg = cfg.clone();
    both_allow_cfg.ai_coding = BotPolicyAction::Allow;
    both_allow_cfg.ai_coding_rpm = 1;
    assert_eq!(
        classify_user_agent("Cursor/0.48.0", &both_allow_cfg, subnet, 601, &limiter),
        InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name: "Cursor",
            action: BotAction::Allow,
        }
    );
}

#[test]
fn datacenter_asn_classification_policy_and_bounded_top_asn_telemetry() {
    use silkgate_proto::GateLevel;

    use super::asn::{
        AsnDisposition, AsnTrafficOutcome, IpNetworkIdentity, evaluate_asn_policy,
        is_private_or_reserved_asn,
    };

    // 1. Private & reserved RFC 6996 ASNs:
    assert!(is_private_or_reserved_asn(0));
    assert!(is_private_or_reserved_asn(23_456));
    assert!(is_private_or_reserved_asn(64_512));
    assert!(is_private_or_reserved_asn(4_200_000_001));
    assert!(!is_private_or_reserved_asn(24_940));
    assert!(!is_private_or_reserved_asn(4_134));

    // 2. Cloud datacenter vs residential/mobile ISP classification:
    let hetzner =
        IpNetworkIdentity::from_raw(Some(24_940), Some("Hetzner Online GmbH"), Some("de"));
    assert!(hetzner.is_datacenter);
    assert_eq!(hetzner.country_code, "DE");

    let custom_vps =
        IpNetworkIdentity::from_raw(Some(77_777), Some("Acme Cloud Hosting VPS"), Some("US"));
    assert!(custom_vps.is_datacenter);

    let chinanet =
        IpNetworkIdentity::from_raw(Some(4_134), Some("Chinanet Telecom Broadband"), Some("cn"));
    assert!(!chinanet.is_datacenter);
    assert_eq!(chinanet.country_code, "CN");

    // 3. Policy disposition matrix (Exempt, Silent -> Checkbox escalation, Deny403, residential passthrough):
    assert_eq!(
        evaluate_asn_policy(GateLevel::Exempt, &hetzner, true, &[], &[24_940]),
        AsnDisposition::PassThrough
    );
    assert_eq!(
        evaluate_asn_policy(GateLevel::Silent, &hetzner, true, &[], &[]),
        AsnDisposition::EscalateToCheckbox
    );
    assert_eq!(
        evaluate_asn_policy(GateLevel::Silent, &hetzner, false, &[], &[]),
        AsnDisposition::PassThrough
    );
    assert_eq!(
        evaluate_asn_policy(GateLevel::Silent, &chinanet, true, &[], &[]),
        AsnDisposition::PassThrough
    );
    assert_eq!(
        evaluate_asn_policy(GateLevel::Silent, &chinanet, true, &[4_134], &[]),
        AsnDisposition::EscalateToCheckbox
    );
    assert_eq!(
        evaluate_asn_policy(GateLevel::Checkbox, &hetzner, true, &[], &[24_940]),
        AsnDisposition::Deny403
    );

    // 4. Bounded Top-ASN metrics (256 cap) & Prometheus exposition:
    let metrics = GatewayMetrics::new();
    metrics.inc_datacenter_escalation();
    metrics.record_asn_traffic(&hetzner, AsnTrafficOutcome::Challenged);
    metrics.record_asn_traffic(&hetzner, AsnTrafficOutcome::Denied);
    metrics.record_asn_traffic(&chinanet, AsnTrafficOutcome::Allowed);
    for idx in 1..=300_u32 {
        let synthetic =
            IpNetworkIdentity::from_raw(Some(100_000 + idx), Some("Edge ISP"), Some("US"));
        metrics.record_asn_traffic(&synthetic, AsnTrafficOutcome::Allowed);
    }
    metrics.record_intercept(InterceptEvent {
        timestamp_unix: 1_760_000_123,
        client_ip: "5.161.88.12",
        host: "",
        method: "GET",
        path: "/docs",
        user_agent: "Mozilla/5.0",
        category: "visitor",
        reason: "datacenter_asn_escalated",
        action: "challenge_checkbox",
        network: Some(&hetzner),
    });

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.datacenter_escalations_total, 1);
    assert_eq!(snapshot.top_asns.first().map(|item| item.asn), Some(24_940));
    assert_eq!(snapshot.top_asns.len(), 12);

    let recent = metrics.recent_intercepts();
    let first = recent.first();
    assert_eq!(first.and_then(|rec| rec.asn), Some(24_940));
    assert_eq!(first.map(|rec| rec.country.as_str()), Some("DE"));
    assert_eq!(first.map(|rec| rec.is_datacenter), Some(true));

    let prom = metrics.render_prometheus();
    assert!(prom.contains("silkgate_datacenter_escalations_total 1"));
    assert!(prom.contains(
        "silkgate_asn_requests_total{asn=\"AS24940\",country=\"DE\",datacenter=\"true\",action=\"challenge\"} 1"
    ));
}

#[test]
fn sorted_ip_set_coalesces_intervals_and_feed_parser_blocks_poisoning() {
    use std::str::FromStr;

    use ipnet::IpNet;

    use super::bot_feeds::{
        FeedParseError, RemoteFeedTarget, SortedIpSet, parse_and_validate_cidr_feed,
    };

    // 1. Overlapping + adjacent IPv4 ranges coalesce into 1 single flat interval:
    let nets: Vec<IpNet> = [
        "198.51.100.0/25",
        "198.51.100.128/25",
        "198.51.100.64/26",
        "2603:1030::/32",
    ]
    .into_iter()
    .filter_map(|raw| IpNet::from_str(raw).ok())
    .collect();
    let set = SortedIpSet::from_nets(nets);
    assert_eq!(set.interval_count(), 2);
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0))));
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 127))));
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 255))));
    assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 99, 255))));
    assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 0))));
    if let Ok(mapped_v6) = "::ffff:198.51.100.42".parse() {
        assert!(set.contains(mapped_v6));
    }
    if let Ok(v6_hit) = "2603:1030:1::5".parse() {
        assert!(set.contains(v6_hit));
    }

    // 2. All 3 feed formats parse cleanly:
    let rfc_json =
        br#"{"prefixes":[{"ipv4Prefix":"20.42.10.176/28"},{"ipv6Prefix":"2603:1030::/32"}]}"#;
    assert_eq!(
        parse_and_validate_cidr_feed(rfc_json).map(|v| v.len()),
        Ok(2)
    );

    let array_json = br#"["51.8.102.0/24", "20.191.45.212"]"#;
    assert_eq!(
        parse_and_validate_cidr_feed(array_json).map(|v| v.len()),
        Ok(2)
    );

    let plain_txt =
        b"# Custom partner crawler CIDR list\n20.42.10.176/28\n20.191.45.212 # inline comment\n";
    assert_eq!(
        parse_and_validate_cidr_feed(plain_txt).map(|v| v.len()),
        Ok(2)
    );

    // 3. Anti-poisoning negative suite (`0.0.0.0/0`, `< /12`, `< /24`, private, loopback, IMDS, CGNAT):
    for poisoned in [
        br#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#.as_slice(),
        br#"{"prefixes":[{"ipv4Prefix":"8.0.0.0/8"}]}"#.as_slice(),
        br#"{"prefixes":[{"ipv6Prefix":"::/0"}]}"#.as_slice(),
        br#"{"prefixes":[{"ipv6Prefix":"2600::/16"}]}"#.as_slice(),
        b"10.0.0.0/16\n".as_slice(),
        b"127.0.0.1/32\n".as_slice(),
        b"169.254.169.254/32\n".as_slice(),
        b"100.64.0.0/16\n".as_slice(),
        b"fd00::/32\n".as_slice(),
    ] {
        assert!(
            matches!(
                parse_and_validate_cidr_feed(poisoned),
                Err(FeedParseError::UnsafePrefix(_))
            ),
            "expected anti-poisoning rejection for payload: {:?}",
            std::str::from_utf8(poisoned)
        );
    }
    assert_eq!(
        parse_and_validate_cidr_feed(br#"{"prefixes":[]}"#),
        Err(FeedParseError::EmptyOrMalformed)
    );

    // 4. Scoped target matching:
    assert!(RemoteFeedTarget::OaiSearchBot.matches_identity(VerifiedCrawlerIdentity::OaiSearchBot));
    assert!(
        !RemoteFeedTarget::OaiSearchBot.matches_identity(VerifiedCrawlerIdentity::PerplexityBot)
    );
    assert!(
        RemoteFeedTarget::VerifiedBots.matches_identity(VerifiedCrawlerIdentity::PerplexityBot)
    );
}

#[test]
fn rfc8555_acme_w3c_cors_preflight_and_multi_ptr_fcrdns_guards() {
    // 1. RFC 8555 ACME HTTP-01 single-segment base64url challenge token:
    assert!(is_rfc_protocol_handshake(plain_req(
        "GET",
        "/.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0",
        None,
        None
    )));
    assert!(is_rfc_protocol_handshake(plain_req(
        "HEAD",
        "/.well-known/acme-challenge/token_123-ABC",
        None,
        None
    )));
    for rejected_acme in [
        ("POST", "/.well-known/acme-challenge/token_123-ABC"),
        ("GET", "/.well-known/acme-challenge/"),
        ("GET", "/.well-known/acme-challenge/../secret"),
        ("GET", "/.well-known/acme-challenge/sub/segment"),
        ("GET", "/.well-known/openid-configuration"),
    ] {
        assert!(!is_rfc_protocol_handshake(plain_req(
            rejected_acme.0,
            rejected_acme.1,
            None,
            None
        )));
    }

    // 2. W3C Fetch Standard CORS preflight (`OPTIONS` + `Origin` + alphabetic `Access-Control-Request-Method`):
    assert!(is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "OPTIONS",
        path: "/api/v1/chat",
        query: None,
        content_type: None,
        origin: Some("https://www.example.com"),
        access_control_request_method: Some("POST"),
    }));
    assert!(!is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "OPTIONS",
        path: "/api/v1/chat",
        query: None,
        content_type: None,
        origin: None,
        access_control_request_method: Some("POST"),
    }));
    assert!(!is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "OPTIONS",
        path: "/api/v1/chat",
        query: None,
        content_type: None,
        origin: Some("https://www.example.com"),
        access_control_request_method: None,
    }));
    assert!(!is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "POST",
        path: "/api/v1/chat",
        query: None,
        content_type: None,
        origin: Some("https://www.example.com"),
        access_control_request_method: Some("POST"),
    }));

    // 3. Multi-PTR FCrDNS (`GHSA-5gwm-367w-7fgj` anti-cross-record spoofing + bounded PTR cap):
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let real_google_ip = IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1));
    let attacker_ips = std::slice::from_ref(&attacker_ip);
    let google_ips = std::slice::from_ref(&real_google_ip);

    // Attacker binds PTR #1 (`attacker.example.net` -> `attacker_ip`) + PTR #2 (`crawl.googlebot.com` -> `real_google_ip`):
    let cross_spoof = [
        ("attacker.example.net.", attacker_ips),
        ("crawl-66-249-66-1.googlebot.com.", google_ips),
    ];
    assert!(!SeoEngine::Googlebot.verify_multi_ptr_records(attacker_ip, &cross_spoof));

    // Legitimate IP whose second PTR record matches both `.googlebot.com` AND `real_google_ip`:
    let valid_multi = [
        ("alias.isp.example.", google_ips),
        ("crawl-66-249-66-1.googlebot.com.", google_ips),
    ];
    assert!(SeoEngine::Googlebot.verify_multi_ptr_records(real_google_ip, &valid_multi));

    // PTR flood exceeding `MAX_FCRDNS_PTR_CANDIDATES` stops after 8 records:
    let mut flooded: Vec<(&str, &[IpAddr])> =
        vec![("noise.invalid.", google_ips); MAX_FCRDNS_PTR_CANDIDATES];
    flooded.push(("crawl-66-249-66-1.googlebot.com.", google_ips));
    assert!(!SeoEngine::Googlebot.verify_multi_ptr_records(real_google_ip, &flooded));
}
