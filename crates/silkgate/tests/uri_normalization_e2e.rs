//! `RFC 3986` path canonicalization, servlet matrix-parameter normalization, and CVE path-traversal regression suite.
//!
//! Verifies route-matching and static-exemption invariants across public URI parser-differential classes:
//! - Servlet `;` matrix parameters and dot-segment combinations (`CVE-2018-11759`, `CVE-2021-28164`,
//!   `CVE-2021-28169`, `CVE-2021-34429`)
//! - Multi-encoded dot-segment path traversal and double-extension / `CGI` dispatch (`CVE-2021-41773`,
//!   `CVE-2021-42013`)
//! - Script `PATH_INFO` suffix confusion (`CVE-2019-11043`)
//! - `Git Smart HTTP` and `RFC 8555 ACME` protocol handshake anti-spoofing.

use silkgate::config::{BotsConfig, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::bots::{
    ProtocolExemptionRequest, canonicalize_policy_path, has_exempt_static_extension,
    is_denied_ai_training_user_agent, is_dynamic_mime_for_static_asset, is_rfc_protocol_handshake,
};
use silkgate_proto::GateLevel;

#[test]
fn servlet_matrix_parameters_and_dot_segment_traversal_canonicalize_cleanly() {
    // 1. Canonical path resolution across RFC 3986 §5.2.4 dot segments, encoded backslashes, and `;` matrix parameters:
    let canonical_cases: &[(&str, &str)] = &[
        ("/api/order.jsp;v=1.js", "/api/order.jsp"),
        ("/api/order.jsp;jsessionid=0123ABCDEF", "/api/order.jsp"),
        ("/api/order.jsp%3bv=1.js", "/api/order.jsp"),
        ("/api/order.jsp%253bv=1.js", "/api/order.jsp"),
        ("/static/..;/admin/panel.jsp", "/admin/panel.jsp"),
        ("/static/..;a=1;b=2/admin/panel.jsp", "/admin/panel.jsp"),
        ("/static/%2e%2e;/admin/panel.jsp", "/admin/panel.jsp"),
        ("/static/.%2e;/admin/panel.jsp", "/admin/panel.jsp"),
        ("/a/b/..;/..;/admin/panel.jsp", "/admin/panel.jsp"),
        ("/%2e/WEB-INF/web.xml", "/WEB-INF/web.xml"),
        ("/static/%2e%2e/WEB-INF/web.xml", "/WEB-INF/web.xml"),
        ("///admin///panel.jsp", "/admin/panel.jsp"),
        ("/static\\..\\admin\\panel.jsp", "/admin/panel.jsp"),
        ("/static%5c..%5cadmin%5cpanel.jsp", "/admin/panel.jsp"),
        // Legitimate session-rewritten static bundle preserves its `.js` / `.woff2` extension:
        ("/static/bundle.js;jsessionid=CAFE1234", "/static/bundle.js"),
        (
            "/assets/inter.woff2;jsessionid=9988;v=2",
            "/assets/inter.woff2",
        ),
    ];

    for &(raw, expected) in canonical_cases {
        assert_eq!(
            canonicalize_policy_path(raw).as_ref(),
            expected,
            "path canonicalization mismatch on `{raw}`"
        );
    }

    // 2. None of the dynamic or matrix-parameter traversal paths may receive static media exemption:
    let forbidden_static_vectors: &[&str] = &[
        "/api/order.jsp;v=1.js",
        "/api/order.jsp%3bv=1.js",
        "/api/order.jsp%253bv=1.js",
        "/api/order.jsp;a=1/fake.png",
        "/api/order.jspx/fake.css",
        "/checkout.do/icon.svg",
        "/login.action/theme.css",
        "/static/..;/admin/panel.jsp",
        "/admin/panel.jsp%00.png",
        "/admin/panel.jsp%0a.css",
    ];
    for &vector in forbidden_static_vectors {
        assert!(
            !has_exempt_static_extension(vector),
            "dynamic path `{vector}` MUST NOT receive static media exemption"
        );
    }
}

#[test]
fn multi_encoded_dot_segments_and_script_path_info_never_bypass_route_gates() {
    let mut config = SilkGateConfig::default_local();
    config.routes = vec![
        RouteRule::new("/cgi-bin/admin.cgi", RouteGateLevel::Checkbox),
        RouteRule::new("/wp-login.php", RouteGateLevel::Checkbox),
        RouteRule::new("/xmlrpc.php", RouteGateLevel::Checkbox),
        RouteRule::new("/admin/*", RouteGateLevel::Checkbox),
        RouteRule {
            host: None,
            pattern: String::from("/api/v1/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(60),
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    // 1. Single-, double-, and triple-encoded dot-segment traversal (`CVE-2021-41773` / `CVE-2021-42013`)
    //    and `PATH_INFO` suffix mutations MUST resolve to the protected `Checkbox` route rule:
    let checkbox_route_mutations: &[&str] = &[
        "/cgi-bin/admin.cgi",
        "/cgi-bin/admin.cgi/logo.png",
        "/cgi-bin/admin.cgi/info/refs",
        "/%63gi-bin/admin.cgi",
        "/%2563gi-bin/admin.cgi",
        "/%252563gi-bin/admin.cgi",
        "//cgi-bin///admin.cgi",
        "/cgi-bin/./admin.cgi",
        "/assets/.%2e/cgi-bin/admin.cgi",
        "/assets/%2e./cgi-bin/admin.cgi",
        "/assets/%%32%65%%32%65/cgi-bin/admin.cgi",
        "/assets/%252e%252e/cgi-bin/admin.cgi",
        "/wp-login.php",
        "/wp-login.php/logo.png",
        "/wp-login.php/extra/segment",
        "/%77p-login.php",
        "/wp-login.php/",
        "/wp-content/..%2fwp-login.php",
        "/wp-content/%%32%65%%32%65/wp-login.php",
        "/xmlrpc.php",
        "/xmlrpc.php/rsd",
        "/%78mlrpc.php/",
        "/public/..;/admin/users",
        "/public/%%32%65%%32%65/admin/users",
    ];
    for &uri in checkbox_route_mutations {
        let matched = config.match_route(uri);
        assert_eq!(
            matched.level,
            GateLevel::Checkbox,
            "mutation `{uri}` bypassed Checkbox route (canonical=`{}`)",
            canonicalize_policy_path(uri)
        );
    }

    // 2. Dynamic-signature API route mutations MUST retain `require_dynamic_sig = true`:
    for &api_uri in &[
        "/api/v1/transfer",
        "/%61pi/v1/transfer",
        "/static/..;/api/v1/transfer;v=1.js",
        "/static/%%32%65%%32%65/api/v1/transfer",
    ] {
        let matched = config.match_route(api_uri);
        assert!(
            matched.require_dynamic_sig,
            "API mutation `{api_uri}` dropped require_dynamic_sig"
        );
    }

    // 3. `CGI` prefixes, multi-extension script filenames, and PHP `PATH_INFO` spoofing MUST NOT get static exemption:
    let path_info_and_double_ext_spoofs: &[&str] = &[
        "/cgi-bin/portal.cgi/fake.png",
        "/CGI-BIN/portal/logo.svg",
        "/%63gi-bin/portal.cgi/app.js",
        "/wp-login.php/logo.png",
        "/wp-login.php/theme.css",
        "/index.php/wp-json/wp/v2/users/avatar.webp",
        "/index.phtml/bundle.mjs",
        "/uploads/backdoor.php.png",
        "/uploads/backdoor.php8.jpg",
        "/uploads/backdoor.phar.svg",
        "/uploads/backdoor.phtml.woff2",
        "/uploads/backdoor.cgi.css",
        "/uploads/backdoor.pl.js",
        "/uploads/backdoor.aspx.ico",
        "/uploads/backdoor.jsp.map",
        "/assets/app.bundle.js.map",
        "/styles/theme.css.map",
    ];
    for &spoof in path_info_and_double_ext_spoofs {
        assert!(
            !has_exempt_static_extension(spoof),
            "script path spoof `{spoof}` MUST NOT receive static exemption"
        );
    }
}

#[test]
fn git_smart_http_and_acme_protocol_handshakes_block_path_info_and_matrix_spoofing() {
    // 1. `PATH_INFO`, `;matrix`, and `%00` attempts to piggyback Git Smart HTTP exemption onto dynamic scripts:
    let spoofed_git_reads: &[&str] = &[
        "/cgi-bin/portal.cgi/info/refs",
        "/%63gi-bin/admin.cgi/info/refs",
        "/wp-login.php/info/refs",
        "/index.php/wp-json/wp/v2/users/info/refs",
        "/api/order.jsp/info/refs",
        "/api/order.jsp;x=/info/refs",
        "/repo.git%00/info/refs",
    ];
    for &path in spoofed_git_reads {
        assert!(
            !is_rfc_protocol_handshake(ProtocolExemptionRequest {
                method: "GET",
                path,
                query: Some("service=git-upload-pack"),
                content_type: None,
                origin: None,
                access_control_request_method: None,
            }),
            "spoofed Git Smart HTTP GET `{path}` MUST NOT be exempted"
        );
    }

    for &post_path in &[
        "/cgi-bin/admin.cgi/git-upload-pack",
        "/wp-login.php/git-upload-pack",
        "/xmlrpc.php/git-receive-pack",
        "/api/order.jsp;x=/git-upload-pack",
    ] {
        assert!(
            !is_rfc_protocol_handshake(ProtocolExemptionRequest {
                method: "POST",
                path: post_path,
                query: None,
                content_type: Some("application/x-git-upload-pack-request"),
                origin: None,
                access_control_request_method: None,
            }),
            "spoofed Git Smart HTTP POST `{post_path}` MUST NOT be exempted"
        );
    }

    // 2. RFC 8555 ACME `HTTP-01` rejects traversal, extra path segments, and script extensions:
    for &bad_acme in &[
        "/.well-known/acme-challenge/../wp-login.php",
        "/.well-known/acme-challenge/tok/extra",
        "/.well-known/acme-challenge/tok.php",
        "/.well-known/acme-challenge/",
    ] {
        assert!(
            !is_rfc_protocol_handshake(ProtocolExemptionRequest {
                method: "GET",
                path: bad_acme,
                query: None,
                content_type: None,
                origin: None,
                access_control_request_method: None,
            }),
            "invalid ACME path `{bad_acme}` MUST NOT be exempted"
        );
    }
}

#[test]
fn blue_team_legitimate_static_assets_and_git_repos_pass_with_zero_false_positives() {
    // 1. Legitimate static assets (including syntax-highlighter grammar bundles like `php.js` and `jsp.mjs`):
    let valid_static_assets: &[&str] = &[
        "/assets/app.8f91c2.js",
        "/assets/prism-php.js",
        "/assets/php.js",
        "/assets/jsp.mjs",
        "/assets/cgi.css",
        "/_next/static/chunks/pages/admin-dashboard.js",
        "/wp-includes/css/dist/block-library/style.min.css",
        "/wp-content/uploads/2026/12/hero.avif",
        "/static/bundle.js;jsessionid=0123456789ABCDEF",
        "/fonts/inter-latin.woff2",
        "/probe/silkgate_wasm.wasm",
        "/site.webmanifest",
    ];
    for &asset in valid_static_assets {
        assert!(
            has_exempt_static_extension(asset),
            "legitimate static subresource `{asset}` MUST remain 0ms exempt"
        );
    }

    // 2. Legitimate Git Smart HTTP (`git clone` / `git fetch`) and ACME `HTTP-01` handshakes:
    assert!(is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "GET",
        path: "/silkgate/gateway.git/info/refs",
        query: Some("service=git-upload-pack"),
        content_type: None,
        origin: None,
        access_control_request_method: None,
    }));
    assert!(is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "POST",
        path: "/silkgate/gateway.git/git-upload-pack",
        query: None,
        content_type: Some("application/x-git-upload-pack-request"),
        origin: None,
        access_control_request_method: None,
    }));
    assert!(is_rfc_protocol_handshake(ProtocolExemptionRequest {
        method: "GET",
        path: "/.well-known/acme-challenge/9f8e7d6c5b4a3210_Valid-Token",
        query: None,
        content_type: None,
        origin: None,
        access_control_request_method: None,
    }));

    // 3. Dynamic MIME circuit-breaker and zero-I/O AI-training User-Agent checks:
    for dynamic_mime in [
        Some("text/html; charset=utf-8"),
        Some("application/xhtml+xml"),
        Some("application/json"),
        Some("application/vnd.api+json"),
        Some("application/problem+json"),
        Some("text/event-stream"),
        Some("application/xml"),
        Some("text/xml"),
    ] {
        assert!(
            is_dynamic_mime_for_static_asset(true, dynamic_mime),
            "expected 2xx `{dynamic_mime:?}` to trigger static-extension dynamic MIME guard"
        );
        assert!(
            !is_dynamic_mime_for_static_asset(false, dynamic_mime),
            "non-2xx (e.g. 404/302) `{dynamic_mime:?}` must NOT trigger dynamic MIME guard"
        );
    }
    for static_mime in [
        Some("application/javascript; charset=utf-8"),
        Some("text/css"),
        Some("image/webp"),
        Some("image/svg+xml"),
        Some("application/manifest+json"),
        Some("font/woff2"),
        Some("application/octet-stream"),
        None,
    ] {
        assert!(
            !is_dynamic_mime_for_static_asset(true, static_mime),
            "legitimate static MIME `{static_mime:?}` must pass with 0 false positives"
        );
    }

    let default_bots = BotsConfig::default();
    assert!(is_denied_ai_training_user_agent(
        "Mozilla/5.0 (compatible; GPTBot/1.2)",
        &default_bots
    ));
    assert!(is_denied_ai_training_user_agent(
        "Bytespider",
        &default_bots
    ));
    assert!(!is_denied_ai_training_user_agent(
        "Googlebot/2.1",
        &default_bots
    ));
    assert!(!is_denied_ai_training_user_agent(
        "Slackbot-LinkExpanding 1.0",
        &default_bots
    ));
}
