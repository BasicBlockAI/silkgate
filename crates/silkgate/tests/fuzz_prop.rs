//! `proptest` adversarial fuzzing for wire parsers, AEAD pass cookies, challenge tokens, and config sanitizers.

use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proptest::prelude::*;
use silkgate::config::{MasterSecret, SilkGateConfig};
use silkgate::core::challenge::{
    ChallengeEngine, ChallengeOutcome, ChallengeSubmission, ChallengeVerifyContext,
};
use silkgate::core::cookie::{
    CanonicalSubnet, CookieVerdict, CookieVerifyParams, ProtocolProfileHash,
    mint_pass_cookie_with_salt, verify_pass_cookie,
};
use silkgate::proxy::handlers::sanitize_return_to;
use silkgate::proxy::rfc9110::{
    UpstreamHostPolicy, has_smuggling_framing_anomaly, is_safe_get_upgrade_request,
    prepare_upstream_request_headers, sanitize_upstream_response_headers,
};
use silkgate::proxy::trusted_ip::{ResolvedClient, TlsFingerprintSource};
use silkgate_proto::vm::{
    VmInputs, derive_hourly_vm_spec, execute_micro_vm, seal_probe_telemetry, unseal_probe_telemetry,
};
use silkgate_proto::wire::{
    CheckboxIntegrityFlags, CheckboxTelemetry, InputKind, PASS_COOKIE_RAW_LEN, SEALED_TELEMETRY_LEN,
};
use silkgate_proto::{GateLevel, REPLAY_WINDOW_PACKETS, ReplayVerdict, ReplayWindow};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn fuzz_cookie_decoder_never_panics_and_detects_every_single_bit_flip(
        arbitrary_input in "\\PC*",
        raw_bytes in prop::array::uniform32(any::<u8>()),
        extra_bytes in prop::array::uniform16(any::<u8>()),
        flip_byte_idx in 0_usize..PASS_COOKIE_RAW_LEN,
        flip_bit in 0_u8..8_u8,
        session_id in any::<u64>(),
        now_unix in 100_000_u64..4_000_000_000_u64,
    ) {
        let master = MasterSecret::from_bytes(raw_bytes);
        let proto = ProtocolProfileHash::from_bytes(extra_bytes);
        let params = CookieVerifyParams {
            now_unix,
            ttl_secs: 14_400,
            spa_grace_secs: 300,
            proto_hash: proto,
        };

        // 1. Arbitrary fuzz strings must never panic.
        let _ = verify_pass_cookie(&master, &arbitrary_input, params, None);

        // 2. Any single-bit mutation anywhere across the 45-byte wire layout must fail authentication.
        let valid_b64 = mint_pass_cookie_with_salt(&master, now_unix, 14_400, session_id, proto, extra_bytes);
        let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
        let decoded = URL_SAFE_NO_PAD.decode_slice(valid_b64.as_bytes(), &mut wire);
        prop_assert_eq!(decoded, Ok(PASS_COOKIE_RAW_LEN));

        if let Some(target_byte) = wire.get_mut(flip_byte_idx) {
            *target_byte ^= 1_u8 << flip_bit;
        }
        let mutated_b64 = URL_SAFE_NO_PAD.encode(wire);
        let verdict = verify_pass_cookie(&master, &mutated_b64, params, None);
        prop_assert!(matches!(verdict, CookieVerdict::Invalid(_)));
    }

    #[test]
    fn fuzz_challenge_verifier_and_return_to_sanitizer_never_panic_or_open_redirect(
        random_tok in "\\PC*",
        sealed_vec in prop::collection::vec(any::<u8>(), SEALED_TELEMETRY_LEN..=SEALED_TELEMETRY_LEN),
        reaction_ms in any::<u32>(),
        hold_ms in any::<u32>(),
        horizontal_hit in any::<u16>(),
        vertical_hit in any::<u16>(),
        jitter in any::<u16>(),
        raw_flags in any::<u16>(),
        pow_nonce in any::<u32>(),
        traj in any::<u64>(),
        vm_seed in any::<u64>(),
        nonce in any::<u64>(),
        mask_key in any::<u64>(),
    ) {
        let Ok(sealed_proof) = <[u8; SEALED_TELEMETRY_LEN]>::try_from(sealed_vec.as_slice()) else {
            return Ok(());
        };
        let master = MasterSecret::from_bytes([0x5A; 32]);
        let engine = ChallengeEngine::new();
        let proto = ProtocolProfileHash::from_bytes([0x11; 16]);
        let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));

        let sub = ChallengeSubmission {
            challenge_token: random_tok.clone(),
            sealed_proof,
        };
        let outcome = engine.verify_submission(
            &master,
            &sub,
            ChallengeVerifyContext {
                now_ms: 1_760_000_000_000,
                proto_hash: proto,
                client_subnet: subnet,
                verify_rpm_limit: 1_000,
                tls_contradiction: false,
            },
        );
        let minted = matches!(outcome, ChallengeOutcome::PassMintCookie { .. });
        prop_assert!(!minted);

        // Verify 64-byte WASM-sealed CheckboxTelemetry round-trip encryption & VM tag integrity:
        let (map, prog) = derive_hourly_vm_spec(vm_seed);
        let cb = CheckboxTelemetry {
            reaction_ms,
            hold_ms,
            hit_x_permille: horizontal_hit,
            hit_y_permille: vertical_hit,
            coalesced_count: 2,
            approach_decel_score: 100,
            path_jitter_score: jitter,
            integrity_flags: raw_flags,
            pow_nonce,
            input_kind: InputKind::Mouse,
            trajectory_hash: traj,
        };
        let inputs = VmInputs {
            nonce,
            probe_flags: 0,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0x1234,
            webgl_float_packed: 0x037F_7F17,
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: Some(cb),
        };
        let sealed_cb = seal_probe_telemetry(&map, &prog, mask_key, inputs);
        let unsealed_cb = unseal_probe_telemetry(sealed_cb, nonce, mask_key, &map, &prog);
        let expected_clamped = CheckboxTelemetry {
            hold_ms: hold_ms.min(0x00FF_FFFF),
            integrity_flags: CheckboxIntegrityFlags::from_bits_truncate(raw_flags).bits(),
            ..cb
        };
        prop_assert_eq!(unsealed_cb.checkbox, Some(expected_clamped));
        let recomputed_tag = execute_micro_vm(
            &map,
            &prog,
            VmInputs {
                checkbox: unsealed_cb.checkbox,
                ..inputs
            },
        );
        prop_assert_eq!(unsealed_cb.vm_tag, recomputed_tag);

        // Open-redirect sanitizer invariant: output always starts with single `/` and never `//` or `\`.
        let clean_ret = sanitize_return_to(&random_tok);
        prop_assert!(clean_ret.starts_with('/'));
        prop_assert!(!clean_ret.starts_with("//"));
        prop_assert!(!clean_ret.contains('\\'));
    }

    #[test]
    fn fuzz_polymorphic_vm_permutation_stream_mask_and_replay_window(
        seed in any::<u64>(),
        mask_key in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..256),
        seq_stream in prop::collection::vec(0_u32..8_192_u32, 1..256),
        toml_noise in "\\PC*",
    ) {
        let (map, _prog) = derive_hourly_vm_spec(seed);
        let mut seen = [false; 8];
        for &code in &map {
            if let Some(slot) = seen.get_mut(usize::from(code)) {
                *slot = true;
            }
        }
        prop_assert_eq!(seen, [true; 8]);

        let mut masked = payload.clone();
        silkgate_proto::vm::apply_stream_mask(&mut masked, mask_key);
        silkgate_proto::vm::apply_stream_mask(&mut masked, mask_key);
        prop_assert_eq!(masked, payload);

        // Compare 33-word RFC 6479 ring bitmap against an ideal unbounded BTreeSet oracle:
        let mut win = ReplayWindow::new();
        let mut oracle_max = 0_u32;
        let mut accepted_set = std::collections::BTreeSet::new();
        for seq in seq_stream {
            let expected = if seq == 0 {
                ReplayVerdict::InvalidZero
            } else if seq > oracle_max {
                oracle_max = seq;
                accepted_set.insert(seq);
                ReplayVerdict::Accepted
            } else if oracle_max - seq >= REPLAY_WINDOW_PACKETS {
                ReplayVerdict::TooOld
            } else if accepted_set.contains(&seq) {
                ReplayVerdict::Duplicate
            } else {
                accepted_set.insert(seq);
                ReplayVerdict::Accepted
            };
            prop_assert_eq!(win.check_and_mark(seq), expected);
        }

        let _ = SilkGateConfig::from_toml_str(&toml_noise);
        let _ = GateLevel::Silent;
    }

    #[test]
    fn fuzz_rfc9110_proxy_hygiene_blocks_connection_stripping_and_rfc7239_spoofing(
        disposable_hop in "x-hop-[a-z]{3,10}",
        via_trusted in any::<bool>(),
        is_https in any::<bool>(),
        octets in prop::array::uniform4(1_u8..254_u8),
        non_zero_cl in 1_u32..65_535_u32,
    ) {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static("public.example.com"));
        headers.insert(http::header::AUTHORIZATION, http::HeaderValue::from_static("Bearer secret-jwt"));
        headers.insert(http::header::COOKIE, http::HeaderValue::from_static("__sg_pass=tok; app=1"));
        headers.insert(http::header::ORIGIN, http::HeaderValue::from_static("https://public.example.com"));
        headers.insert("sec-fetch-mode", http::HeaderValue::from_static("cors"));
        headers.insert("forwarded", http::HeaderValue::from_static("for=127.0.0.1;host=evil.local;proto=https"));
        headers.insert("x-forwarded-for", http::HeaderValue::from_static("198.51.100.55"));
        headers.insert("cf-connecting-ip", http::HeaderValue::from_static("127.0.0.1"));
        headers.insert("true-client-ip", http::HeaderValue::from_static("127.0.0.1"));
        headers.insert("x-client-ip", http::HeaderValue::from_static("127.0.0.1"));
        headers.insert("x-silkgate-tls-ciphers", http::HeaderValue::from_static("TLS_AES_128_GCM_SHA256"));
        headers.insert("proxy-connection", http::HeaderValue::from_static("keep-alive"));
        if let Ok(hop_name) = http::HeaderName::from_bytes(disposable_hop.as_bytes()) {
            headers.insert(hop_name, http::HeaderValue::from_static("disposable"));
        }

        // Attacker nominates BOTH protected security/routing headers AND a disposable custom hop header:
        let conn_attack = format!(
            "authorization, cookie, host, content-length, x-forwarded-for, x-real-ip, origin, sec-fetch-mode, {disposable_hop}"
        );
        if let Ok(conn_val) = http::HeaderValue::from_str(&conn_attack) {
            headers.insert(http::header::CONNECTION, conn_val);
        }

        let peer_ip = IpAddr::V4(Ipv4Addr::from(octets));
        prepare_upstream_request_headers(
            &mut headers,
            UpstreamHostPolicy {
                upstream_authority: Some("127.0.0.1:3000"),
                incoming_authority: None,
                preserve_host: true,
                target_host: None,
            },
            ResolvedClient {
                client_ip: peer_ip,
                is_https,
                via_trusted_proxy: via_trusted,
                missing_forwarded_proto: false,
                tls_source: TlsFingerprintSource::DirectOrProxyPassthrough,
                untrusted_peer_observation: None,
            },
            false,
        );

        // 1. Protected end-to-end auth/session/CORS/Host headers MUST survive `Connection:` stripping!
        prop_assert_eq!(
            headers.get(http::header::HOST).and_then(|v| v.to_str().ok()),
            Some("public.example.com")
        );
        prop_assert_eq!(
            headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
            Some("Bearer secret-jwt")
        );
        prop_assert_eq!(
            headers.get(http::header::COOKIE).and_then(|v| v.to_str().ok()),
            Some("__sg_pass=tok; app=1")
        );
        prop_assert_eq!(
            headers.get(http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            Some("https://public.example.com")
        );
        prop_assert_eq!(
            headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()),
            Some("cors")
        );

        // 2. Disposable custom hop header, `Connection`, `Proxy-Connection`, and internal sideband headers MUST be purged!
        prop_assert!(!headers.contains_key(disposable_hop.as_str()));
        prop_assert!(!headers.contains_key(http::header::CONNECTION));
        prop_assert!(!headers.contains_key("proxy-connection"));
        prop_assert!(!headers.contains_key("x-silkgate-tls-ciphers"));

        // 3. Direct public peer (`!via_trusted`) MUST have RFC 7239 `Forwarded` & CDN IP headers purged!
        let peer_str = peer_ip.to_string();
        prop_assert_eq!(
            headers.get("x-real-ip").and_then(|v| v.to_str().ok()),
            Some(peer_str.as_str())
        );
        if via_trusted {
            prop_assert_eq!(
                headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                Some("198.51.100.55")
            );
        } else {
            prop_assert!(!headers.contains_key("forwarded"));
            prop_assert!(!headers.contains_key("cf-connecting-ip"));
            prop_assert!(!headers.contains_key("true-client-ip"));
            prop_assert!(!headers.contains_key("x-client-ip"));
            prop_assert_eq!(
                headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                Some(peer_str.as_str())
            );
        }

        // 4. Response sanitizer MUST protect `Set-Cookie` and `Content-Length` against upstream `Connection:` bugs:
        let mut resp_hdrs = http::HeaderMap::new();
        resp_hdrs.insert(http::header::SET_COOKIE, http::HeaderValue::from_static("sid=1"));
        resp_hdrs.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("42"));
        resp_hdrs.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("set-cookie, content-length, keep-alive"),
        );
        sanitize_upstream_response_headers(&mut resp_hdrs);
        prop_assert!(resp_hdrs.contains_key(http::header::SET_COOKIE));
        prop_assert!(resp_hdrs.contains_key(http::header::CONTENT_LENGTH));
        prop_assert!(!resp_hdrs.contains_key(http::header::CONNECTION));

        // 5. Anti-Upgrade-Smuggling: non-GET or non-zero Content-Length MUST never qualify for 101 tunneling:
        let mut upg = http::HeaderMap::new();
        upg.insert(http::header::CONNECTION, http::HeaderValue::from_static("Upgrade"));
        upg.insert(http::header::UPGRADE, http::HeaderValue::from_static("websocket"));
        prop_assert!(is_safe_get_upgrade_request(&http::Method::GET, &upg));
        prop_assert!(!is_safe_get_upgrade_request(&http::Method::POST, &upg));
        if let Ok(cl_hv) = http::HeaderValue::from_str(&non_zero_cl.to_string()) {
            upg.insert(http::header::CONTENT_LENGTH, cl_hv.clone());
            prop_assert!(!is_safe_get_upgrade_request(&http::Method::GET, &upg));

            // 6. RFC 9112 §6.3 `CL + TE` and `HTTP/1.0 + TE` framing anomalies MUST always be flagged:
            upg.insert(http::header::TRANSFER_ENCODING, http::HeaderValue::from_static("chunked"));
            prop_assert!(has_smuggling_framing_anomaly(http::Version::HTTP_11, &upg));
            upg.remove(http::header::CONTENT_LENGTH);
            prop_assert!(has_smuggling_framing_anomaly(http::Version::HTTP_10, &upg));
            prop_assert!(!has_smuggling_framing_anomaly(http::Version::HTTP_11, &upg));
            upg.insert(http::header::TRANSFER_ENCODING, cl_hv);
        }
    }

    #[test]
    fn fuzz_dynamic_api_sig_verifier_never_panics_and_detects_every_single_bit_flip(
        arbitrary_text in ".*",
        bit_to_flip in 0usize..256,
        seq in 1u32..10_000,
    ) {
        use std::fmt::Write as _;
        use silkgate::config::MasterSecret;
        use silkgate::core::api_shield::{DynamicApiShield, VerifyApiSigInput};
        use silkgate::core::cookie::ProtocolProfileHash;
        use silkgate_proto::api_sig::{
            ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash, seal_api_request_sig,
        };

        let master = MasterSecret::from_bytes([0x93; 32]);
        let proto = ProtocolProfileHash::compute(&[b"fuzz-proto"], None);
        let now_unix = 1_765_500_000_u64;
        let shield = DynamicApiShield::new();

        // 1. Arbitrary header strings never panic:
        let _ = shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id: 42,
            proto_hash: proto,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/fuzz",
            query: None,
            raw_sig_header: Some(&arbitrary_text),
        });

        // 2. Flipping any single bit across bytes 1..32 (masked claims + 128-bit SipHash tag) MUST fail verification:
        let material = DynamicApiShield::mint_sdk_init_material(&master, 42, proto, now_unix);
        let schedule = ApiSigKeySchedule {
            key_k0: u64::from_str_radix(&material.k0_hex, 16).unwrap_or(0),
            key_k1: u64::from_str_radix(&material.k1_hex, 16).unwrap_or(0),
            opcode_map_le: u64::from_str_radix(&material.map_hex, 16).unwrap_or(0),
            program_lo_le: u64::from_str_radix(&material.prog_lo_hex, 16).unwrap_or(0),
            program_hi_le: u64::from_str_radix(&material.prog_hi_hex, 16).unwrap_or(0),
        };
        let target_hash = compute_request_target_hash("POST", "/api/fuzz", Some("k=1"));
        let mut raw_sig = seal_api_request_sig(
            schedule,
            ApiSigClaims {
                epoch_lsb: material.epoch_lsb,
                webdriver_flagged: false,
                human_idle_secs: 5,
                timestamp_unix: u32::try_from(now_unix).unwrap_or(0),
                tab_id: 0x1234_5678,
                seq,
            },
            target_hash,
        );
        let byte_idx = bit_to_flip / 8;
        let bit_mask = 1_u8 << (bit_to_flip % 8);
        if let Some(slot) = raw_sig.get_mut(byte_idx) {
            *slot ^= bit_mask;
        }
        let mut flipped_hex = String::with_capacity(64);
        for &byte in &raw_sig {
            let _ = write!(flipped_hex, "{byte:02x}");
        }
        let verify_result = shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id: 42,
            proto_hash: proto,
            now_unix,
            method: "POST",
            host: None,
            path: "/api/fuzz",
            query: Some("k=1"),
            raw_sig_header: Some(&flipped_hex),
        });
        prop_assert!(verify_result.is_err());
    }

    #[test]
    fn fuzz_api_ticket_and_html_head_scanner_never_panic_or_corrupt_streams(
        arbitrary_text in "\\PC*",
        raw_html in prop::collection::vec(any::<u8>(), 0..512),
        chunk_step in 1_usize..64_usize,
        raw_key in prop::array::uniform32(any::<u8>()),
        proto_bytes in prop::array::uniform16(any::<u8>()),
        flip_byte_idx in 0_usize..PASS_COOKIE_RAW_LEN,
        flip_bit in 0_u8..8_u8,
        now_unix in 100_000_u64..4_000_000_000_u64,
        session_id in any::<u64>(),
    ) {
        use silkgate::core::api_ticket::{
            ApiTrustScopeHash, MintApiTicketInput, VerifyApiTicketInput, mint_api_sig_ticket,
            split_compound_api_sig_header, verify_api_sig_ticket,
        };
        use silkgate::core::sdk_html_scan::{
            HtmlSdkScanDecision, build_csp_compatible_sdk_script_tag,
            scan_html_head_for_sdk_injection,
        };

        let _ = split_compound_api_sig_header(&arbitrary_text);
        let _ = build_csp_compatible_sdk_script_tag(&[arbitrary_text.as_str()]);
        let decision = scan_html_head_for_sdk_injection(&raw_html, true);
        if let HtmlSdkScanDecision::InjectAt(offset) = decision {
            prop_assert!(offset <= raw_html.len());
        }
        let mut cursor = 0_usize;
        let mut accum = Vec::new();
        while cursor < raw_html.len() {
            let end = (cursor + chunk_step).min(raw_html.len());
            if let Some(slice) = raw_html.get(cursor..end) {
                accum.extend_from_slice(slice);
            }
            cursor = end;
            let _ = scan_html_head_for_sdk_injection(&accum, cursor == raw_html.len());
        }

        let master = MasterSecret::from_bytes(raw_key);
        let proto = ProtocolProfileHash::from_bytes(proto_bytes);
        let Some(scope_a) = ApiTrustScopeHash::from_canonical_domains(&[String::from("a.example")]) else {
            return Ok(());
        };
        let Some(scope_b) = ApiTrustScopeHash::from_canonical_domains(&[String::from("b.example")]) else {
            return Ok(());
        };
        let _ = verify_api_sig_ticket(
            &master,
            VerifyApiTicketInput {
                encoded_ticket: &arbitrary_text,
                now_unix,
                proto_hash: proto,
                scope_hash: scope_a,
            },
            None,
        );

        let ticket = mint_api_sig_ticket(
            &master,
            MintApiTicketInput {
                now_unix,
                ttl_secs: 3_600,
                session_id,
                assurance: GateLevel::Silent,
                proto_hash: proto,
                scope_hash: scope_a,
            },
        );
        // Ticket must never authenticate on another scope or as a pass cookie:
        prop_assert_eq!(
            verify_api_sig_ticket(
                &master,
                VerifyApiTicketInput {
                    encoded_ticket: &ticket,
                    now_unix,
                    proto_hash: proto,
                    scope_hash: scope_b,
                },
                None,
            ),
            None
        );
        let as_cookie = verify_pass_cookie(
            &master,
            &ticket,
            CookieVerifyParams {
                now_unix,
                ttl_secs: 14_400,
                spa_grace_secs: 300,
                proto_hash: proto,
            },
            None,
        );
        prop_assert!(matches!(as_cookie, CookieVerdict::Invalid(_)));

        let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
        prop_assert_eq!(
            URL_SAFE_NO_PAD.decode_slice(ticket.as_bytes(), &mut wire),
            Ok(PASS_COOKIE_RAW_LEN)
        );
        if let Some(slot) = wire.get_mut(flip_byte_idx) {
            *slot ^= 1_u8 << flip_bit;
        }
        let tampered = URL_SAFE_NO_PAD.encode(wire);
        prop_assert_eq!(
            verify_api_sig_ticket(
                &master,
                VerifyApiTicketInput {
                    encoded_ticket: &tampered,
                    now_unix,
                    proto_hash: proto,
                    scope_hash: scope_a,
                },
                None,
            ),
            None
        );
    }
}
