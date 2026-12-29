//! Comprehensive unit tests for multi-domain `Host` normalization, wildcard vs. RFC 6125 matching,
//! host-scoped `RouteRule` evaluation, origin discovery domain scoping, and intercept telemetry isolation.

use std::borrow::Cow;

use silkgate_proto::GateLevel;

use super::agent_readiness::{OriginDiscoveryInput, analyze_origin_discovery};
use super::bot_policy::BotsConfig;
use super::bots::canonicalize_policy_path;
use super::metrics::{GatewayMetrics, InterceptEvent, InterceptRecord};
use super::metrics_lifecycle::ChallengeResolution;
use super::route_policy::{
    RouteGateLevel, RouteRule, canonicalize_host_pattern, host_pattern_matches,
    host_pattern_matches_rfc6125_single_label, normalize_request_host,
};

#[test]
fn normalize_request_host_borrows_lowercase_and_handles_ports_ipv4_ipv6_and_fqdn_dots() {
    // Already-lowercase DNS host borrows with zero heap allocation:
    assert!(matches!(
        normalize_request_host("blog.example.com"),
        Some(Cow::Borrowed("blog.example.com"))
    ));
    assert!(matches!(
        normalize_request_host("  blog.example.com:8443  "),
        Some(Cow::Borrowed("blog.example.com"))
    ));
    assert!(matches!(
        normalize_request_host("blog.example.com.:443"),
        Some(Cow::Borrowed("blog.example.com"))
    ));

    // Uppercase converts to owned lowercase without port or trailing dot:
    assert_eq!(
        normalize_request_host("API.Sub-1.Example.COM.:65535").as_deref(),
        Some("api.sub-1.example.com")
    );
    assert_eq!(
        normalize_request_host("xn--fiqs8s.example.com:80").as_deref(),
        Some("xn--fiqs8s.example.com")
    );
    assert_eq!(
        normalize_request_host("localhost:3000").as_deref(),
        Some("localhost")
    );

    // IPv4 and IPv6 literals (bracketed with/without port, and bare IPv6):
    assert_eq!(
        normalize_request_host("198.51.100.42:8080").as_deref(),
        Some("198.51.100.42")
    );
    assert_eq!(
        normalize_request_host("[2001:db8::1]:8443").as_deref(),
        Some("2001:db8::1")
    );
    assert_eq!(normalize_request_host("[::1]").as_deref(), Some("::1"));
    assert_eq!(
        normalize_request_host("2001:0db8:0:0::1").as_deref(),
        Some("2001:db8::1")
    );
}

#[test]
fn normalize_request_host_rejects_smuggling_invalid_ports_overlong_labels_and_bad_syntax() {
    let long_label = "a".repeat(64);
    let overlong_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    let invalid_inputs = [
        "",
        "   ",
        ".",
        "..",
        "example.com..",
        ".example.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad_underscore.example.com",
        "example.com:0",
        "example.com:65536",
        "example.com:",
        "example.com:abc",
        "example.com:80:80",
        "[::1]:0",
        "[::1]:99999",
        "[::1]extra",
        "[not-ipv6]:443",
        "user@example.com",
        "example.com/path",
        "example.com\\path",
        "example.com?query=1",
        "example.com#frag",
        "exa mple.com",
        "example.com\r\nx-injected: 1",
        "example.com\0",
        "*.example.com",
        &format!("{long_label}.example.com"),
        &overlong_host,
    ];
    for raw in invalid_inputs {
        assert_eq!(
            normalize_request_host(raw),
            None,
            "expected normalize_request_host({raw:?}) to fail closed"
        );
    }
}

#[test]
fn canonicalize_host_pattern_accepts_valid_exact_and_multi_label_wildcards_and_rejects_hazards() {
    assert_eq!(
        canonicalize_host_pattern("  Blog.Example.COM. "),
        Ok(String::from("blog.example.com"))
    );
    assert_eq!(
        canonicalize_host_pattern("*.Dev.Example.COM."),
        Ok(String::from("*.dev.example.com"))
    );
    assert_eq!(
        canonicalize_host_pattern("localhost"),
        Ok(String::from("localhost"))
    );
    assert_eq!(
        canonicalize_host_pattern("127.0.0.1"),
        Ok(String::from("127.0.0.1"))
    );
    assert_eq!(
        canonicalize_host_pattern("[2001:0db8::1]"),
        Ok(String::from("2001:db8::1"))
    );
    assert_eq!(
        canonicalize_host_pattern("2001:0db8::1"),
        Ok(String::from("2001:db8::1"))
    );

    let rejected_patterns = [
        "",
        "   ",
        "*",
        "*.",
        "*.com",
        "*.localhost",
        "*.127.0.0.1",
        "*.*.example.com",
        "sub.*.example.com",
        "api*.example.com",
        "*example.com",
        "*.bad..example.com",
        "example.com..",
        "http://example.com",
        "https://*.example.com",
        "example.com:8080",
        "*.example.com:443",
        "[::1]:8080",
        "example.com/api",
        "admin@example.com",
        "example.com?a=1",
        "example.com#top",
        "-bad.example.com",
    ];
    for pattern in rejected_patterns {
        assert!(
            canonicalize_host_pattern(pattern).is_err(),
            "expected canonicalize_host_pattern({pattern:?}) to be rejected"
        );
    }
}

#[test]
fn routing_wildcard_matches_multi_level_subdomains_while_rfc6125_sni_wildcard_is_single_label_only()
{
    // Routing wildcard `*.example.com` covers `a.example.com` and `a.b.example.com`, but NEVER apex or suffix collisions:
    assert!(host_pattern_matches("*.example.com", "a.example.com"));
    assert!(host_pattern_matches("*.example.com", "a.b.c.example.com"));
    assert!(!host_pattern_matches("*.example.com", "example.com"));
    assert!(!host_pattern_matches("*.example.com", "badexample.com"));
    assert!(!host_pattern_matches("*.example.com", ".example.com"));

    // RFC 6125 §6.4.3 X.509 SNI wildcard `*.example.com` covers ONLY single-label `a.example.com`:
    assert!(host_pattern_matches_rfc6125_single_label(
        "*.example.com",
        "a.example.com"
    ));
    assert!(!host_pattern_matches_rfc6125_single_label(
        "*.example.com",
        "a.b.example.com"
    ));
    assert!(!host_pattern_matches_rfc6125_single_label(
        "*.example.com",
        "example.com"
    ));
    assert!(!host_pattern_matches_rfc6125_single_label(
        "*.example.com",
        "badexample.com"
    ));
    assert!(!host_pattern_matches_rfc6125_single_label(
        "*.example.com",
        ".example.com"
    ));

    // Exact patterns match identically across both helpers (including bracketed IPv6 canonicalization):
    assert!(host_pattern_matches(
        "Blog.Example.com.",
        "blog.example.com"
    ));
    assert!(host_pattern_matches_rfc6125_single_label(
        "Blog.Example.com.",
        "blog.example.com"
    ));
    assert!(host_pattern_matches("[2001:db8::1]", "2001:db8::1"));
}

#[test]
fn route_rule_host_and_canonical_path_resist_traversal_matrix_params_and_cross_domain_bleed() {
    let chat_api = RouteRule::new("/api/*", RouteGateLevel::Checkbox).with_host("chat.example.com");
    let wild_docs =
        RouteRule::new("/docs/*", RouteGateLevel::Exempt).with_host("*.dev.example.com");
    let global_fallback = RouteRule::new("/*", RouteGateLevel::Silent);

    let traversal_api = canonicalize_policy_path("/public/../api/v1;jsessionid=123");
    assert_eq!(traversal_api, "/api/v1");

    assert!(chat_api.matches_host_and_canonical_path(Some("chat.example.com"), &traversal_api));
    assert!(!chat_api.matches_host_and_canonical_path(Some("blog.example.com"), &traversal_api));
    assert!(!chat_api.matches_host_and_canonical_path(None, &traversal_api));

    let docs_path = canonicalize_policy_path("/docs/getting-started");
    assert!(wild_docs.matches_host_and_canonical_path(Some("pr-9.dev.example.com"), &docs_path));
    assert!(wild_docs.matches_host_and_canonical_path(Some("a.b.dev.example.com"), &docs_path));
    assert!(!wild_docs.matches_host_and_canonical_path(Some("dev.example.com"), &docs_path));
    assert!(global_fallback.matches_host_and_canonical_path(None, &docs_path));
}

#[test]
fn origin_discovery_respects_host_scoped_route_exemptions() {
    let input = OriginDiscoveryInput {
        expected_host: Some(String::from("docs.example.com")),
        robots_txt: Some(String::from(
            "User-agent: *\nAllow: /\nSitemap: https://docs.example.com/sitemap.xml\n",
        )),
        llms_txt: Some(String::from(
            "# Docs\n- [Intro](https://docs.example.com/intro.md)\n",
        )),
        has_llms_full_txt: true,
        has_api_catalog: false,
        has_mcp_json: false,
    };

    // Exemption on `other.example.com` MUST NOT satisfy `docs.example.com`:
    let wrong_host_routes = vec![
        RouteRule::new("/llms.txt", RouteGateLevel::Exempt).with_host("other.example.com"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let report_missing =
        analyze_origin_discovery(&input, &BotsConfig::default(), &wrong_host_routes, true);
    assert!(
        report_missing
            .missing_exempt_routes
            .contains(&String::from("/llms.txt"))
    );

    // Exemption on `*.example.com` satisfies `docs.example.com`:
    let matching_host_routes = vec![
        RouteRule::new("/llms.txt", RouteGateLevel::Exempt).with_host("*.example.com"),
        RouteRule::new("/llms-full.txt", RouteGateLevel::Exempt).with_host("docs.example.com"),
        RouteRule::new("/sitemap.xml", RouteGateLevel::Exempt).with_host("docs.example.com"),
        RouteRule::new("/intro.md", RouteGateLevel::Exempt).with_host("docs.example.com"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let report_covered =
        analyze_origin_discovery(&input, &BotsConfig::default(), &matching_host_routes, true);
    assert!(
        report_covered.missing_exempt_routes.is_empty(),
        "expected zero missing routes, got {:?}",
        report_covered.missing_exempt_routes
    );
}

#[test]
fn gateway_metrics_isolates_concurrent_same_ip_challenges_by_host_and_preserves_json_compat() {
    let metrics = GatewayMetrics::new();

    // Same IP visits `/login` on two different virtual hosts before either `/__silkgate/challenge` binds its nonce:
    let id_a = metrics.record_intercept(InterceptEvent {
        timestamp_unix: 1_700_000_000,
        client_ip: "198.51.100.88",
        host: "site-a.example.com",
        method: "GET",
        path: "/login",
        user_agent: "Mozilla/5.0",
        category: "visitor",
        reason: "no_valid_pass_cookie",
        action: "challenge_silent",
        network: None,
    });
    let id_b = metrics.record_intercept(InterceptEvent {
        timestamp_unix: 1_700_000_001,
        client_ip: "198.51.100.88",
        host: "site-b.example.com",
        method: "GET",
        path: "/login",
        user_agent: "Mozilla/5.0",
        category: "visitor",
        reason: "no_valid_pass_cookie",
        action: "challenge_silent",
        network: None,
    });

    // Binding nonce for `site-a.example.com` MUST attach to `id_a`, NOT the newer `id_b`:
    metrics.bind_recent_pending_challenge_nonce(
        "198.51.100.88",
        "site-a.example.com",
        "/login",
        0xAAAA_1111,
    );
    metrics.bind_recent_pending_challenge_nonce(
        "198.51.100.88",
        "site-b.example.com",
        "/login",
        0xBBBB_2222,
    );
    assert_eq!(
        metrics
            .resolve_challenge_nonce(0xAAAA_1111, ChallengeResolution::Passed(GateLevel::Silent)),
        Some(id_a)
    );
    assert_eq!(
        metrics.resolve_challenge_nonce(
            0xBBBB_2222,
            ChallengeResolution::Rejected {
                detail: Some("bad_pow"),
            }
        ),
        Some(id_b)
    );

    let recent = metrics.recent_intercepts();
    let rec_a = recent.iter().find(|r| r.id == id_a);
    let rec_b = recent.iter().find(|r| r.id == id_b);
    assert_eq!(rec_a.map(|r| r.action.as_str()), Some("passed_silent"));
    assert_eq!(rec_b.map(|r| r.action.as_str()), Some("failed_challenge"));

    // Legacy persisted JSON without `"host"` deserializes to `""` and omits `"host"` when re-serialized:
    let legacy_json = r#"{"id":1,"timestamp_unix":10,"client_ip":"1.1.1.1","method":"GET","path":"/x","user_agent":"ua","category":"visitor","reason":"r","action":"api_403_json"}"#;
    let parsed: InterceptRecord =
        serde_json::from_str(legacy_json).unwrap_or_else(|_| InterceptRecord {
            id: 0,
            timestamp_unix: 0,
            client_ip: String::new(),
            asn: None,
            as_org: String::new(),
            country: String::new(),
            is_datacenter: false,
            host: String::from("unexpected"),
            method: String::new(),
            path: String::new(),
            user_agent: String::new(),
            category: String::new(),
            reason: String::new(),
            action: String::new(),
            verify_detail: None,
            challenge_nonce: None,
        });
    assert_eq!(parsed.host, "");
    let reserialized = serde_json::to_string(&parsed).unwrap_or_default();
    assert!(!reserialized.contains("\"host\""));
}
