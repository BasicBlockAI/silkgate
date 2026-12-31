//! Unit tests for host-bound `X-Silkgate-Sig` target hashes, domain-separated cross-subdomain
//! `api_ticket` cryptography, and bounded-window (`<= 16 KiB`) HTML `<head>` `sdk.js` scanning.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use silkgate_proto::GateLevel;
use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash,
    compute_request_target_hash_with_host, seal_api_request_sig,
};
use silkgate_proto::wire::PASS_COOKIE_RAW_LEN;

use super::api_shield::{ApiSigRejectReason, DynamicApiShield, VerifyApiSigInput};
use super::api_ticket::{
    API_TICKET_MAX_TTL_SECS, ApiTrustScopeHash, MintApiTicketInput, VerifyApiTicketInput,
    domain_scope_matches_host, mint_api_sig_ticket, split_compound_api_sig_header,
    verify_api_sig_ticket, verify_api_sig_ticket_staged,
};
use super::cookie::{
    CookieRejectReason, CookieVerdict, CookieVerifyParams, MAX_VERIFIED_COOKIE_TICKETS,
    ProtocolProfileHash, VerifiedCookieCache, mint_pass_cookie, verify_pass_cookie,
};
use super::sdk_html_scan::{
    HtmlSdkScanDecision, MAX_HTML_INJECT_SCAN_BYTES, build_csp_compatible_sdk_script_tag,
    scan_html_head_for_sdk_injection,
};
use super::secret::MasterSecret;

fn parse_u64_hex(hex: &str) -> u64 {
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn simulate_chunked_html_injection(html: &[u8], script_tag: &[u8], chunk_size: usize) -> Vec<u8> {
    let step = chunk_size.max(1);
    let mut scan_buf = Vec::new();
    let mut passthrough = false;
    let mut output = Vec::with_capacity(html.len() + script_tag.len());

    let mut pos = 0_usize;
    while pos < html.len() {
        let end = (pos + step).min(html.len());
        let chunk = html.get(pos..end).unwrap_or(&[]);
        pos = end;

        if passthrough {
            output.extend_from_slice(chunk);
            continue;
        }
        scan_buf.extend_from_slice(chunk);
        match scan_html_head_for_sdk_injection(&scan_buf, false) {
            HtmlSdkScanDecision::NeedMoreBytes if scan_buf.len() < MAX_HTML_INJECT_SCAN_BYTES => {}
            HtmlSdkScanDecision::InjectAt(offset) => {
                output.extend_from_slice(scan_buf.get(..offset).unwrap_or(&[]));
                output.extend_from_slice(script_tag);
                output.extend_from_slice(scan_buf.get(offset..).unwrap_or(&[]));
                scan_buf.clear();
                passthrough = true;
            }
            HtmlSdkScanDecision::NeedMoreBytes | HtmlSdkScanDecision::SkipUnchanged => {
                output.append(&mut scan_buf);
                passthrough = true;
            }
        }
    }

    if !passthrough && !scan_buf.is_empty() {
        match scan_html_head_for_sdk_injection(&scan_buf, true) {
            HtmlSdkScanDecision::InjectAt(offset) => {
                output.extend_from_slice(scan_buf.get(..offset).unwrap_or(&[]));
                output.extend_from_slice(script_tag);
                output.extend_from_slice(scan_buf.get(offset..).unwrap_or(&[]));
            }
            HtmlSdkScanDecision::NeedMoreBytes | HtmlSdkScanDecision::SkipUnchanged => {
                output.extend_from_slice(&scan_buf);
            }
        }
    }
    output
}

#[test]
fn host_bound_target_hash_prevents_cross_subdomain_replay_and_normalizes_ports() {
    let legacy_no_host = compute_request_target_hash("POST", "/v1/pay", Some("amt=100"));
    let none_host = compute_request_target_hash_with_host("POST", None, "/v1/pay", Some("amt=100"));
    assert_eq!(legacy_no_host, none_host);

    let api_host_hash = compute_request_target_hash_with_host(
        "post",
        Some("API.EXAMPLE.COM:8443"),
        "/v1/pay",
        Some("amt=100"),
    );
    let canonical_api_hash = compute_request_target_hash_with_host(
        "POST",
        Some("api.example.com."),
        "/v1/pay",
        Some("amt=100"),
    );
    let pay_host_hash = compute_request_target_hash_with_host(
        "POST",
        Some("pay.example.com"),
        "/v1/pay",
        Some("amt=100"),
    );
    assert_eq!(api_host_hash, canonical_api_hash);
    assert_ne!(api_host_hash, pay_host_hash);
    assert_ne!(api_host_hash, legacy_no_host);

    // Mint a real signature bound to `api.example.com` and verify compound `<ticket>.<sig>` parsing
    // plus cross-host replay rejection onto `pay.example.com`:
    let master = MasterSecret::from_bytes([0x4E; 32]);
    let proto = ProtocolProfileHash::compute(&[b"h2", b"chrome-135"], None);
    let session_id = 0x9988_7766_5544_3322;
    let now_unix = 1_766_000_100_u64;
    let shield = DynamicApiShield::new();
    let material = DynamicApiShield::mint_sdk_init_material(&master, session_id, proto, now_unix);
    let schedule = ApiSigKeySchedule {
        key_k0: parse_u64_hex(&material.k0_hex),
        key_k1: parse_u64_hex(&material.k1_hex),
        opcode_map_le: parse_u64_hex(&material.map_hex),
        program_lo_le: parse_u64_hex(&material.prog_lo_hex),
        program_hi_le: parse_u64_hex(&material.prog_hi_hex),
    };
    let scope = ApiTrustScopeHash::from_canonical_domains(&[String::from("example.com")]);
    assert!(scope.is_some());
    let Some(scope_hash) = scope else {
        return;
    };
    let ticket = mint_api_sig_ticket(
        &master,
        MintApiTicketInput {
            now_unix,
            ttl_secs: 3_600,
            session_id,
            assurance: GateLevel::Silent,
            proto_hash: proto,
            scope_hash,
        },
    );

    let sig_for_api = encode_hex32(&seal_api_request_sig(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 2,
            timestamp_unix: 1_766_000_100,
            tab_id: 0x1020_3040,
            seq: 1,
        },
        api_host_hash,
    ));
    let compound = format!("{ticket}.{sig_for_api}");

    // Cross-host replay onto `pay.example.com` fails BEFORE marking sequence 1 consumed:
    let wrong_host = shield.verify_request(VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix,
        method: "POST",
        host: Some("pay.example.com"),
        path: "/v1/pay",
        query: Some("amt=100"),
        raw_sig_header: Some(&compound),
    });
    assert_eq!(wrong_host, Err(ApiSigRejectReason::CryptoOrTargetMismatch));

    // Legitimate destination `api.example.com` succeeds once, then rejects replay:
    let ok_host = shield.verify_request(VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix,
        method: "POST",
        host: Some("api.example.com"),
        path: "/v1/pay",
        query: Some("amt=100"),
        raw_sig_header: Some(&compound),
    });
    assert_eq!(ok_host, Ok(()));

    let replayed = shield.verify_request(VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix,
        method: "POST",
        host: Some("api.example.com"),
        path: "/v1/pay",
        query: Some("amt=100"),
        raw_sig_header: Some(&compound),
    });
    assert_eq!(replayed, Err(ApiSigRejectReason::ReplayedSequence));
}

#[test]
fn domain_scope_and_compound_header_splitter_handle_boundaries() {
    assert!(domain_scope_matches_host("example.com", "example.com"));
    assert!(domain_scope_matches_host("example.com", "api.example.com"));
    assert!(domain_scope_matches_host(
        "example.com",
        "v2.api.example.com"
    ));
    assert!(!domain_scope_matches_host(
        "example.com",
        "evil-example.com"
    ));
    assert!(!domain_scope_matches_host("example.com", "com"));
    assert!(!domain_scope_matches_host("", "example.com"));

    let valid_60 = "a".repeat(60);
    let valid_64 = "f".repeat(64);
    assert_eq!(
        split_compound_api_sig_header(&valid_64),
        Some((None, valid_64.as_str()))
    );
    let compound_wire = format!("{valid_60}.{valid_64}");
    assert_eq!(
        split_compound_api_sig_header(&compound_wire),
        Some((Some(valid_60.as_str()), valid_64.as_str()))
    );
    assert_eq!(split_compound_api_sig_header(""), None);
    assert_eq!(split_compound_api_sig_header("short.sig"), None);
    assert_eq!(
        split_compound_api_sig_header(&format!("{valid_60}.{valid_64}.extra")),
        None
    );
}

#[test]
fn api_ticket_enforces_domain_separation_trust_scope_isolation_ttl_and_cache() {
    let master = MasterSecret::from_bytes([0x7C; 32]);
    let proto = ProtocolProfileHash::compute(&[b"h2", b"firefox-136"], None);
    let now_unix = 1_766_100_000_u64;
    let session_id = 0xDEAD_BEEF_CAFE_0001;
    let cache = VerifiedCookieCache::new();

    let Some(alice_scope) =
        ApiTrustScopeHash::from_canonical_domains(&[String::from("alice.example")])
    else {
        return;
    };
    let Some(bob_scope) = ApiTrustScopeHash::from_canonical_domains(&[String::from("bob.example")])
    else {
        return;
    };
    assert!(ApiTrustScopeHash::from_canonical_domains(&[]).is_none());
    assert_ne!(alice_scope, bob_scope);

    let checkbox_ticket = mint_api_sig_ticket(
        &master,
        MintApiTicketInput {
            now_unix,
            ttl_secs: 99_999, // clamped to API_TICKET_MAX_TTL_SECS (7,200s)
            session_id,
            assurance: GateLevel::Checkbox,
            proto_hash: proto,
            scope_hash: alice_scope,
        },
    );
    assert_eq!(checkbox_ticket.len(), 60);

    // 1. Valid verification populates and hits VerifiedCookieCache cleanly:
    for _ in 0..2 {
        let verified = verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &checkbox_ticket,
                now_unix: now_unix + 3_500,
                proto_hash: proto,
                scope_hash: alice_scope,
            },
            Some(&cache),
        );
        assert_eq!(verified, Some((session_id, GateLevel::Checkbox)));
    }

    // 2. Cross-tenant scope isolation: Alice's cached ticket MUST fail on Bob's domain!
    assert_eq!(
        verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &checkbox_ticket,
                now_unix: now_unix + 10,
                proto_hash: proto,
                scope_hash: bob_scope,
            },
            Some(&cache),
        ),
        None
    );

    // 3. Cryptographic domain separation (`b"sg-apisig-t1"` vs `b"sg-cookie-v1"`):
    //    Stuffing an API ticket into `__sg_pass` cookie MUST fail, and vice versa!
    let cookie_verdict = verify_pass_cookie(
        &master,
        &checkbox_ticket,
        CookieVerifyParams {
            now_unix,
            ttl_secs: 14_400,
            spa_grace_secs: 300,
            proto_hash: proto,
        },
        Some(&cache),
    );
    assert_eq!(
        cookie_verdict,
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );

    let real_cookie = mint_pass_cookie(&master, now_unix, 14_400, session_id, proto);
    assert_eq!(
        verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &real_cookie,
                now_unix,
                proto_hash: proto,
                scope_hash: alice_scope,
            },
            Some(&cache),
        ),
        None
    );

    // 4. Clamped 2-hour TTL expiry & single-bit tamper rejection:
    assert_eq!(
        verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &checkbox_ticket,
                now_unix: now_unix + u64::from(API_TICKET_MAX_TTL_SECS) + 1,
                proto_hash: proto,
                scope_hash: alice_scope,
            },
            Some(&cache),
        ),
        None
    );

    let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
    assert_eq!(
        URL_SAFE_NO_PAD.decode_slice(checkbox_ticket.as_bytes(), &mut wire),
        Ok(PASS_COOKIE_RAW_LEN)
    );
    for idx in 0..PASS_COOKIE_RAW_LEN {
        let mut flipped = wire;
        if let Some(byte) = flipped.get_mut(idx) {
            *byte ^= 0x01;
        }
        let mutated = URL_SAFE_NO_PAD.encode(flipped);
        assert_eq!(
            verify_api_sig_ticket(
                &master,
                VerifyApiTicketInput {
                    encoded_ticket: &mutated,
                    now_unix,
                    proto_hash: proto,
                    scope_hash: alice_scope,
                },
                None,
            ),
            None,
            "ticket bit flip at byte {idx} must fail verification"
        );
    }
}

#[test]
fn html_head_scanner_preserves_charset_skips_comments_deduplicates_and_streams_chunk_invariantly() {
    let tag = b"<script src=\"/__silkgate/sdk.js\"></script>";

    // 1. Standard Vite/React SPA with `<meta charset>`, `<style>` containing fake `</head><script>`, and module script:
    let spa_html = br#"<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Docs mentioning /__silkgate/sdk.js in title</title>
    <!-- <script src="/__silkgate/sdk.js"></script> commented out old tag -->
    <style>.code::before { content: "</head><script src='fake.js'>"; }</style>
    <link rel="stylesheet" href="/assets/app.css">
    <script type="module" src="/assets/index.js"></script>
  </head>
  <body><div id="root"></div></body>
</html>"#;

    let full_injected = simulate_chunked_html_injection(spa_html, tag, spa_html.len());
    let full_str = String::from_utf8_lossy(&full_injected);
    // Injected right before `<script type="module"`, AFTER `<meta charset>` and `<style>`:
    assert!(full_str.contains(
        "<link rel=\"stylesheet\" href=\"/assets/app.css\">\n    <script src=\"/__silkgate/sdk.js\"></script><script type=\"module\" src=\"/assets/index.js\"></script>"
    ));

    // Byte-by-byte (`1B`, `2B`, `5B`, `13B`, `64B`) streaming invariance:
    for chunk_size in [1, 2, 5, 13, 64] {
        let streamed = simulate_chunked_html_injection(spa_html, tag, chunk_size);
        assert_eq!(
            streamed, full_injected,
            "chunk size {chunk_size} produced different output from single-buffer scan"
        );
    }

    // 2. Idempotent deduplication: an already-injected or cross-origin `<script src=".../__silkgate/sdk.js">` is skipped:
    let already_present = simulate_chunked_html_injection(&full_injected, tag, 3);
    assert_eq!(already_present, full_injected);

    let cross_origin_manual = br#"<html><head><SCRIPT defer SRC="https://api.example.com/__silkgate/sdk.js"></SCRIPT></head><body>ok</body></html>"#;
    assert_eq!(
        scan_html_head_for_sdk_injection(cross_origin_manual, true),
        HtmlSdkScanDecision::SkipUnchanged
    );

    // 3. HTML without `<head>` (e.g. partial HTMX fragment `<div>hello</div>`) is left untouched:
    let fragment = b"<div class=\"card\"><p>Partial fragment</p></div>";
    assert_eq!(
        simulate_chunked_html_injection(fragment, tag, 2),
        fragment.to_vec()
    );

    // 4. Giant >16 KiB inline `<style>` inside `<head>` still injects safely right after `<meta charset>` on window flush:
    let mut giant_style_html = Vec::from(
        &b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Big CSS</title><style>"[..],
    );
    giant_style_html.extend(std::iter::repeat_n(b'a', 20 * 1024));
    giant_style_html.extend_from_slice(
        b"</style><script src=\"/app.js\"></script></head><body>ok</body></html>",
    );
    let giant_out = simulate_chunked_html_injection(&giant_style_html, tag, 1024);
    let giant_str = String::from_utf8_lossy(&giant_out);
    assert!(giant_str.contains(
        "<meta charset=\"utf-8\"><title>Big CSS</title><script src=\"/__silkgate/sdk.js\"></script><style>"
    ));

    // 5. Inline JS code containing string literal `'<script src="/__silkgate/sdk.js"></script>'`
    //    must NOT fool the HTML scanner into skipping real `<head>` injection:
    let inline_js_mention = b"<!doctype html><html><head><title>Docs</title></head><body><script>const snippet = '<script src=\"/__silkgate/sdk.js\"></script>';</script></body></html>";
    let inline_js_out = simulate_chunked_html_injection(inline_js_mention, tag, 7);
    let inline_js_str = String::from_utf8_lossy(&inline_js_out);
    assert!(
        inline_js_str.contains(
            "<head><title>Docs</title><script src=\"/__silkgate/sdk.js\"></script></head>"
        )
    );
}

#[test]
fn csp_script_tag_builder_extracts_nonces_and_skips_incompatible_policies() {
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&[]).as_deref(),
        Some("<script src=\"/__silkgate/sdk.js\"></script>")
    );
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&["default-src 'self'; img-src *"]).as_deref(),
        Some("<script src=\"/__silkgate/sdk.js\"></script>")
    );
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&[
            "default-src 'none'; script-src 'nonce-AbCdEf0123+/==' 'strict-dynamic'"
        ])
        .as_deref(),
        Some("<script nonce=\"AbCdEf0123+/==\" src=\"/__silkgate/sdk.js\"></script>")
    );
    // W3C CSP3: `script-src-elem` overrides `script-src` and `default-src` for `<script>` elements:
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&[
            "default-src 'none'; script-src 'none'; script-src-elem 'nonce-Elem99_nonce'"
        ])
        .as_deref(),
        Some("<script nonce=\"Elem99_nonce\" src=\"/__silkgate/sdk.js\"></script>")
    );

    // Restrictive hash-only, `'none'`, nonce-less `'strict-dynamic'`, or conflicting multi-header nonces skip cleanly:
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&["script-src 'sha256-xyz123='"]),
        None
    );
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&["default-src 'none'"]),
        None
    );
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&["script-src 'strict-dynamic'"]),
        None
    );
    assert_eq!(
        build_csp_compatible_sdk_script_tag(&[
            "script-src 'nonce-firstNonce1111'",
            "script-src 'nonce-secondNonce2222'"
        ]),
        None
    );
}

#[test]
fn verified_ticket_cache_enforces_exact_hard_cap_under_concurrent_waves_and_defers_uncommitted_misses()
 {
    use std::sync::{Arc, Barrier};

    let master = Arc::new(MasterSecret::from_bytes([0x42_u8; 32]));
    let cache = Arc::new(VerifiedCookieCache::new());
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let Some(scope_hash) =
        ApiTrustScopeHash::from_canonical_domains(&[String::from("example.com")])
    else {
        return;
    };
    let now_unix = 1_760_100_000_u64;

    // 1. Staged ticket verification without `.commit(...)` NEVER inserts into `VerifiedCookieCache`:
    let uncommitted_ticket = mint_api_sig_ticket(
        &master,
        MintApiTicketInput {
            now_unix,
            ttl_secs: 300,
            session_id: 0x1122_3344,
            assurance: GateLevel::Silent,
            proto_hash: proto,
            scope_hash,
        },
    );
    let staged = verify_api_sig_ticket_staged(
        &master,
        VerifyApiTicketInput {
            encoded_ticket: &uncommitted_ticket,
            now_unix: now_unix + 1,
            proto_hash: proto,
            scope_hash,
        },
        Some(&cache),
    );
    assert!(staged.is_some_and(|(_, _, pending)| pending.is_some()));
    assert_eq!(
        cache.len(),
        0,
        "uncommitted ticket miss must not enter VerifiedCookieCache before signature verification"
    );

    // 2. Short-horizon tickets (`ttl_secs = 3`) are NOT inflated to `60s` and expire strictly at `now_unix + 3`:
    let short_ticket = mint_api_sig_ticket(
        &master,
        MintApiTicketInput {
            now_unix,
            ttl_secs: 3,
            session_id: 0x5566_7788,
            assurance: GateLevel::Silent,
            proto_hash: proto,
            scope_hash,
        },
    );
    assert_eq!(
        verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &short_ticket,
                now_unix: now_unix + 3,
                proto_hash: proto,
                scope_hash,
            },
            None,
        ),
        Some((0x5566_7788, GateLevel::Silent))
    );
    assert_eq!(
        verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &short_ticket,
                now_unix: now_unix + 4,
                proto_hash: proto,
                scope_hash,
            },
            None,
        ),
        None,
        "short-horizon ticket must expire strictly at `now_unix + ttl_secs`"
    );

    // 3. Synchronized 8-thread concurrent insertion waves (`8 * 3,072 = 24,576` fresh tickets > `16,384` cap):
    let thread_count = 8_usize;
    let per_thread = 3_072_usize;
    let barrier = Arc::new(Barrier::new(thread_count));
    let mut handles = Vec::with_capacity(thread_count);
    for worker in 0..thread_count {
        let master_ref = Arc::clone(&master);
        let cache_ref = Arc::clone(&cache);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut tickets = Vec::with_capacity(per_thread);
            for seq in 0..per_thread {
                let sid = u64::try_from(worker * 100_000 + seq + 1).unwrap_or(1);
                tickets.push(mint_api_sig_ticket(
                    &master_ref,
                    MintApiTicketInput {
                        now_unix,
                        ttl_secs: 3_600,
                        session_id: sid,
                        assurance: GateLevel::Silent,
                        proto_hash: proto,
                        scope_hash,
                    },
                ));
            }
            barrier_ref.wait();
            for encoded in &tickets {
                let res = verify_api_sig_ticket(
                    &master_ref,
                    VerifyApiTicketInput {
                        encoded_ticket: encoded,
                        now_unix: now_unix + 5,
                        proto_hash: proto,
                        scope_hash,
                    },
                    Some(&cache_ref),
                );
                assert!(res.is_some());
                assert!(
                    cache_ref.len() <= MAX_VERIFIED_COOKIE_TICKETS,
                    "concurrent cache length {} exceeded hard cap {}",
                    cache_ref.len(),
                    MAX_VERIFIED_COOKIE_TICKETS
                );
            }
        }));
    }
    for handle in handles {
        assert!(handle.join().is_ok());
    }
    assert_eq!(cache.len(), MAX_VERIFIED_COOKIE_TICKETS);
}

#[test]
fn html_head_scanner_injects_before_foreign_base_tag_and_skips_pre_head_base() {
    let tag = b"<script nonce=\"N0nc3\" src=\"/__silkgate/sdk.js\"></script>";
    let foreign_base_html = b"<!doctype html><html><head><meta charset=\"utf-8\"><base href=\"https://attacker.example/cdn/\"><link rel=\"stylesheet\" href=\"app.css\"></head><body>ok</body></html>";
    let base_full =
        simulate_chunked_html_injection(foreign_base_html, tag, foreign_base_html.len());
    let base_full_str = String::from_utf8_lossy(&base_full);
    assert!(
        base_full_str.contains(
            "<meta charset=\"utf-8\"><script nonce=\"N0nc3\" src=\"/__silkgate/sdk.js\"></script><base href=\"https://attacker.example/cdn/\">"
        ),
        "sdk.js must be injected strictly before `<base>`, got: {base_full_str}"
    );
    for chunk_size in [1, 2, 3, 7, 19] {
        assert_eq!(
            simulate_chunked_html_injection(foreign_base_html, tag, chunk_size),
            base_full,
            "chunk size {chunk_size} around `<base>` diverged"
        );
    }

    let pre_head_base = b"<!doctype html><base href=\"https://attacker.example/\"><head><title>X</title></head><body>ok</body></html>";
    assert_eq!(
        simulate_chunked_html_injection(pre_head_base, tag, 3),
        pre_head_base.to_vec(),
        "pre-`<head>` `<base>` must skip injection rather than copying a nonce onto a retargeted URL"
    );
}
