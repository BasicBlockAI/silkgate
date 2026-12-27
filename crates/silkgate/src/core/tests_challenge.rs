//! Unit tests (positive and negative) for polymorphic micro-VM challenges, nonce replay filters, and Level 2 checkbox kinematics.

use std::net::{IpAddr, Ipv4Addr};

use silkgate_proto::GateLevel;
use silkgate_proto::vm::{VmInputs, solve_checkbox_pow};
use silkgate_proto::wire::{
    CheckboxIntegrityFlags, CheckboxTelemetry, InputKind, ProbeFlags, SEALED_TELEMETRY_LEN,
};

use super::api_shield::{SessionRateVerdict, SessionRouteRateLimiter};
use super::challenge::{
    ChallengeEngine, ChallengeOutcome, ChallengeRejectReason, ChallengeSubmission,
    ChallengeVerifyContext, SubnetRateLimiter,
};
use super::cookie::{
    CanonicalSubnet, CookieVerdict, CookieVerifyParams, MAX_VERIFIED_COOKIE_TICKETS,
    ProtocolProfileHash, VerifiedCookieCache, mint_pass_cookie_with_salt, verify_pass_cookie,
};
use super::secret::MasterSecret;

pub(super) fn sample_master() -> MasterSecret {
    MasterSecret::from_bytes([0x42_u8; 32])
}

pub(super) fn submit_checkbox_with_auto_pow(
    engine: &ChallengeEngine,
    master: &MasterSecret,
    now_ms: u64,
    context: ChallengeVerifyContext,
    probe_flags: u32,
    worker_xor_digest: u32,
    checkbox: Option<CheckboxTelemetry>,
) -> ChallengeOutcome {
    let challenge = engine.issue_challenge(master, now_ms, GateLevel::Checkbox, context.proto_hash);
    let checkbox_with_pow = checkbox.map(|sample| CheckboxTelemetry {
        pow_nonce: solve_checkbox_pow(challenge.nonce, &challenge.opcode_map),
        ..sample
    });
    let sealed = silkgate_proto::vm::seal_probe_telemetry(
        &challenge.opcode_map,
        &challenge.program,
        challenge.stream_mask_key,
        VmInputs {
            nonce: challenge.nonce,
            probe_flags,
            worker_xor_digest,
            webgl_renderer_hash: 0x9999,
            webgl_float_packed: u32::from_be_bytes([3, 127, 127, 23]),
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: checkbox_with_pow,
        },
    );
    engine.verify_submission(
        master,
        &ChallengeSubmission {
            challenge_token: challenge.challenge_token,
            sealed_proof: sealed,
        },
        context,
    )
}

#[test]
fn challenge_engine_passes_clean_browser_escalates_ambiguity_and_blocks_replay() {
    let master = sample_master();
    let engine = ChallengeEngine::new();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome"], None);
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
    let now_ms = 1_760_000_000_000_u64;
    let clean_gl_packed = u32::from_be_bytes([3, 127, 127, 23]);

    let chal = engine.issue_challenge(&master, now_ms, GateLevel::Silent, proto);
    let clean_sealed = silkgate_proto::vm::seal_probe_telemetry(
        &chal.opcode_map,
        &chal.program,
        chal.stream_mask_key,
        VmInputs {
            nonce: chal.nonce,
            probe_flags: 0,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0xABCD_1234,
            webgl_float_packed: clean_gl_packed,
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: None,
        },
    );
    let clean_sub = ChallengeSubmission {
        challenge_token: chal.challenge_token,
        sealed_proof: clean_sealed,
    };
    let ctx = ChallengeVerifyContext {
        now_ms: now_ms + 85,
        proto_hash: proto,
        client_subnet: subnet,
        verify_rpm_limit: 30,
        tls_contradiction: false,
    };
    assert!(matches!(
        engine.verify_submission(&master, &clean_sub, ctx),
        ChallengeOutcome::PassMintCookie { .. }
    ));
    assert_eq!(
        engine.verify_submission(&master, &clean_sub, ctx),
        ChallengeOutcome::Rejected(ChallengeRejectReason::NonceReplayed)
    );

    let chal2 = engine.issue_challenge(&master, now_ms, GateLevel::Silent, proto);
    let cdp_flags = ProbeFlags::CDP_SIDE_CHANNEL;
    let cdp_sealed = silkgate_proto::vm::seal_probe_telemetry(
        &chal2.opcode_map,
        &chal2.program,
        chal2.stream_mask_key,
        VmInputs {
            nonce: chal2.nonce,
            probe_flags: cdp_flags,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0xABCD_1234,
            webgl_float_packed: u32::from_be_bytes([1, 127, 127, 23]),
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: None,
        },
    );
    let cdp_sub = ChallengeSubmission {
        challenge_token: chal2.challenge_token,
        sealed_proof: cdp_sealed,
    };
    let escalated = engine.verify_submission(&master, &cdp_sub, ctx);
    assert_eq!(
        engine.verify_submission(&master, &cdp_sub, ctx),
        ChallengeOutcome::Rejected(ChallengeRejectReason::NonceReplayed),
        "escalated silent submission must also consume its single-use nonce"
    );
    assert!(
        matches!(escalated, ChallengeOutcome::EscalateToCheckbox(_)),
        "expected Silent -> Checkbox escalation, got {escalated:?}"
    );
    let ChallengeOutcome::EscalateToCheckbox(cb_chal) = escalated else {
        return;
    };
    assert_eq!(cb_chal.required_level, GateLevel::Checkbox);

    let cb_pow = solve_checkbox_pow(cb_chal.nonce, &cb_chal.opcode_map);
    let cb_sealed = silkgate_proto::vm::seal_probe_telemetry(
        &cb_chal.opcode_map,
        &cb_chal.program,
        cb_chal.stream_mask_key,
        VmInputs {
            nonce: cb_chal.nonce,
            probe_flags: cdp_flags,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0xABCD_1234,
            webgl_float_packed: clean_gl_packed,
            layout_w1_milli_px: 11_800,
            layout_w2_milli_px: 25_700,
            checkbox: Some(CheckboxTelemetry {
                reaction_ms: 640,
                hold_ms: 75,
                hit_x_permille: 0,
                hit_y_permille: 0,
                coalesced_count: 0,
                approach_decel_score: 0,
                path_jitter_score: 0,
                integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
                pow_nonce: cb_pow,
                input_kind: InputKind::Keyboard,
                trajectory_hash: 0xABCD_EF01_2345_6789,
            }),
        },
    );
    let cb_sub = ChallengeSubmission {
        challenge_token: cb_chal.challenge_token,
        sealed_proof: cb_sealed,
    };
    // Level 2 Checkbox honors a 2-minute interactive human window (`+45s` passes cleanly):
    let interactive_ctx = ChallengeVerifyContext {
        now_ms: now_ms + 45_000,
        verify_rpm_limit: 0,
        tls_contradiction: true,
        ..ctx
    };
    assert!(matches!(
        engine.verify_submission(&master, &cb_sub, interactive_ctx),
        ChallengeOutcome::PassMintCookie { .. }
    ));
}

#[test]
fn challenge_verifier_rejects_tampered_expired_corrupted_and_rate_limited_proofs() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    let now_ms = 1_760_000_000_000_u64;
    let clean_gl = u32::from_be_bytes([3, 127, 127, 23]);
    let engine = ChallengeEngine::new();
    let ctx = ChallengeVerifyContext {
        now_ms: now_ms + 200,
        proto_hash: proto,
        client_subnet: subnet,
        verify_rpm_limit: 4,
        tls_contradiction: false,
    };

    let chal = engine.issue_challenge(&master, now_ms, GateLevel::Silent, proto);
    let valid_sealed = silkgate_proto::vm::seal_probe_telemetry(
        &chal.opcode_map,
        &chal.program,
        chal.stream_mask_key,
        VmInputs {
            nonce: chal.nonce,
            probe_flags: 0,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0x9999,
            webgl_float_packed: clean_gl,
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: None,
        },
    );

    assert_eq!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: String::from("tampered-token"),
                sealed_proof: valid_sealed,
            },
            ctx
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidToken)
    );

    assert_eq!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: chal.challenge_token.clone(),
                sealed_proof: valid_sealed,
            },
            ChallengeVerifyContext {
                now_ms: now_ms + 15_000,
                ..ctx
            }
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::ExpiredToken)
    );

    let mut corrupted_proof = valid_sealed;
    if let Some(last_byte) = corrupted_proof.get_mut(SEALED_TELEMETRY_LEN - 1) {
        *last_byte ^= 0x01;
    }
    assert_eq!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: chal.challenge_token.clone(),
                sealed_proof: corrupted_proof,
            },
            ctx
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidVmProof)
    );
    // Garbage proof MUST NOT consume `nonce` before VM validation: genuine proof still succeeds once!
    assert!(matches!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: chal.challenge_token,
                sealed_proof: valid_sealed,
            },
            ctx
        ),
        ChallengeOutcome::PassMintCookie { .. }
    ));

    assert_eq!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: String::from("any"),
                sealed_proof: valid_sealed,
            },
            ChallengeVerifyContext {
                verify_rpm_limit: 2,
                ..ctx
            }
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::RateLimited)
    );
}

#[test]
fn checkbox_physics_verifier_rejects_missing_telemetry_synthetic_clicks_and_replays() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)));
    let now_ms = 1_760_000_000_000_u64;
    let engine = ChallengeEngine::new();
    let ctx = ChallengeVerifyContext {
        now_ms: now_ms + 200,
        proto_hash: proto,
        client_subnet: subnet,
        verify_rpm_limit: 50,
        tls_contradiction: false,
    };
    let valid_cb = CheckboxTelemetry {
        reaction_ms: 480,
        hold_ms: 62,
        hit_x_permille: 340,
        hit_y_permille: 580,
        coalesced_count: 3,
        approach_decel_score: 140,
        path_jitter_score: 85,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 0,
        input_kind: InputKind::Mouse,
        trajectory_hash: 0x1234_5678_9ABC_DEF0,
    };

    assert_eq!(
        submit_checkbox_with_auto_pow(&engine, &master, now_ms, ctx, 0, 0, None),
        ChallengeOutcome::Rejected(ChallengeRejectReason::MissingCheckboxTelemetry)
    );

    let bot_cb = CheckboxTelemetry {
        hold_ms: 12,
        coalesced_count: 0,
        approach_decel_score: 0,
        ..valid_cb
    };
    assert_eq!(
        submit_checkbox_with_auto_pow(&engine, &master, now_ms, ctx, 0, 0, Some(bot_cb)),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics)
    );

    assert!(matches!(
        submit_checkbox_with_auto_pow(&engine, &master, now_ms, ctx, 0, 0, Some(valid_cb)),
        ChallengeOutcome::PassMintCookie { .. }
    ));

    // Replaying the exact same `trajectory_hash` on a fresh challenge MUST be rejected:
    assert_eq!(
        submit_checkbox_with_auto_pow(&engine, &master, now_ms, ctx, 0, 0, Some(valid_cb)),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics)
    );
}

#[test]
fn checkbox_physics_accepts_upper_secondary_monitor_wayland_and_tap_to_click_trackpad() {
    let master = sample_master();
    let protocol_hash = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let client_subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 101)));
    let now_ms = 1_760_000_000_000_u64;
    let engine = ChallengeEngine::new();
    let verify_context = ChallengeVerifyContext {
        now_ms: now_ms + 200,
        proto_hash: protocol_hash,
        client_subnet,
        verify_rpm_limit: 50,
        tls_contradiction: false,
    };

    // 1. Upper secondary monitor / Wayland viewport-relative hit coordinates with genuine cursor approach pass:
    let upper_cb = CheckboxTelemetry {
        reaction_ms: 480,
        hold_ms: 62,
        hit_x_permille: 412,
        hit_y_permille: 618,
        coalesced_count: 3,
        approach_decel_score: 140,
        path_jitter_score: 64,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 0,
        input_kind: InputKind::Mouse,
        trajectory_hash: 0x5566_7788_99AA_BBCC,
    };
    assert!(matches!(
        submit_checkbox_with_auto_pow(
            &engine,
            &master,
            now_ms,
            verify_context,
            0,
            0,
            Some(upper_cb)
        ),
        ChallengeOutcome::PassMintCookie { .. }
    ));

    // 2. macOS Tap-to-Click trackpad (`hold_ms == 0` paired with `coalesced_count >= 1`) passes:
    let tap_cb = CheckboxTelemetry {
        reaction_ms: 260,
        hold_ms: 0,
        hit_x_permille: 380,
        hit_y_permille: 520,
        coalesced_count: 3,
        approach_decel_score: 0,
        path_jitter_score: 40,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 0,
        input_kind: InputKind::Mouse,
        trajectory_hash: 0xCAFE_BABE_0001,
    };
    assert!(matches!(
        submit_checkbox_with_auto_pow(&engine, &master, now_ms, verify_context, 0, 0, Some(tap_cb)),
        ChallengeOutcome::PassMintCookie { .. }
    ));

    // 3. Screen-reader VoiceOver / NVDA virtual click (`ASSISTIVE_TECH_CLICK`, `hold_ms == 0`) passes:
    let voiceover_cb = CheckboxTelemetry {
        reaction_ms: 520,
        hold_ms: 0,
        hit_x_permille: 0,
        hit_y_permille: 0,
        coalesced_count: 0,
        approach_decel_score: 0,
        path_jitter_score: 0,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE
            | CheckboxIntegrityFlags::ASSISTIVE_TECH_CLICK,
        pow_nonce: 0,
        input_kind: InputKind::Keyboard,
        trajectory_hash: 0xCAFE_BABE_A117,
    };
    assert!(matches!(
        submit_checkbox_with_auto_pow(
            &engine,
            &master,
            now_ms,
            verify_context,
            0,
            0,
            Some(voiceover_cb),
        ),
        ChallengeOutcome::PassMintCookie { .. }
    ));

    // 4. Synthetic teleported click (`reaction_ms < 80`, `hold_ms == 0`, `coalesced_count == 0`) fails:
    let zero_cb = CheckboxTelemetry {
        reaction_ms: 5,
        hold_ms: 0,
        hit_x_permille: 500,
        hit_y_permille: 500,
        coalesced_count: 0,
        approach_decel_score: 0,
        path_jitter_score: 0,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 0,
        input_kind: InputKind::Mouse,
        trajectory_hash: 0xCAFE_BABE_0002,
    };
    assert_eq!(
        submit_checkbox_with_auto_pow(
            &engine,
            &master,
            now_ms,
            verify_context,
            0,
            0,
            Some(zero_cb)
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics)
    );
}

#[test]
fn bounded_dashmap_tables_preserve_live_quotas_at_capacity_and_prune_next_minute() {
    let now_unix = 1_760_000_000_u64;

    // 1. SubnetRateLimiter (`MAX_SUBNET_RATE_BUCKETS = 16_384`): preserves active quotas at capacity,
    //    rate-limits overflow admissions in the same minute, and reclaims all slots in the next minute.
    let subnet_limiter = SubnetRateLimiter::new();
    let first_subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(subnet_limiter.check_and_increment(first_subnet, now_unix, 1));
    for idx in 1..16_384_u32 {
        let b1 = u8::try_from(10 + ((idx >> 16) & 0x7F)).unwrap_or(10);
        let b2 = u8::try_from((idx >> 8) & 0xFF).unwrap_or(0);
        let b3 = u8::try_from(idx & 0xFF).unwrap_or(0);
        let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(b1, b2, b3, 1)));
        assert!(subnet_limiter.check_and_increment(subnet, now_unix, 10));
    }
    let overflow_subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 99, 1)));
    assert!(!subnet_limiter.check_and_increment(overflow_subnet, now_unix, 10));
    assert!(
        !subnet_limiter.check_and_increment(first_subnet, now_unix, 1),
        "first subnet's exhausted rpm=1 quota must not be reset by capacity pressure"
    );
    assert!(subnet_limiter.check_and_increment(overflow_subnet, now_unix + 60, 10));

    // 2. VerifiedCookieCache (`MAX_VERIFIED_COOKIE_TICKETS = 16_384`):
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let cookie_cache = VerifiedCookieCache::new();
    for session_id in 1..=17_000_u64 {
        let mut salt = [0_u8; 16];
        if let Some(slot) = salt.first_chunk_mut::<8>() {
            *slot = session_id.to_be_bytes();
        }
        let cookie = mint_pass_cookie_with_salt(&master, now_unix, 3_600, session_id, proto, salt);
        assert!(matches!(
            verify_pass_cookie(
                &master,
                &cookie,
                CookieVerifyParams {
                    now_unix,
                    ttl_secs: 3_600,
                    spa_grace_secs: 120,
                    proto_hash: proto,
                },
                Some(&cookie_cache),
            ),
            CookieVerdict::Valid { .. }
        ));
    }
    assert!(cookie_cache.len() <= MAX_VERIFIED_COOKIE_TICKETS);

    // 3. SessionRouteRateLimiter (`MAX_SESSION_RATE_BUCKETS = 32_768`): preserves active quotas at capacity.
    let session_limiter = SessionRouteRateLimiter::new();
    assert_eq!(
        session_limiter.check_and_increment(1, 0, 1, now_unix),
        SessionRateVerdict::Allowed
    );
    for session_id in 2..=32_768_u64 {
        assert_eq!(
            session_limiter.check_and_increment(session_id, 0, 30, now_unix),
            SessionRateVerdict::Allowed
        );
    }
    assert!(matches!(
        session_limiter.check_and_increment(32_769, 0, 30, now_unix),
        SessionRateVerdict::RateLimited { .. }
    ));
    assert!(
        matches!(
            session_limiter.check_and_increment(1, 0, 1, now_unix),
            SessionRateVerdict::RateLimited { .. }
        ),
        "session 1 exhausted rpm=1 quota must not be reset by capacity pressure"
    );
    assert_eq!(
        session_limiter.check_and_increment(32_769, 0, 30, now_unix + 60),
        SessionRateVerdict::Allowed
    );
}

#[test]
fn nat_safe_default_never_429_blocks_shared_campus_subnet() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let shared_nat_subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(202, 112, 50, 1)));
    let now_ms = 1_760_000_000_000_u64;
    let clean_gl = u32::from_be_bytes([3, 127, 127, 23]);
    let engine = ChallengeEngine::new();
    let nat_safe_ctx = ChallengeVerifyContext {
        now_ms: now_ms + 300,
        proto_hash: proto,
        client_subnet: shared_nat_subnet,
        verify_rpm_limit: 0,
        tls_contradiction: false,
    };

    // 100 rogue invalid tokens from one dorm room NEVER implicate or `429`-block 60 innocent
    // classmates behind the exact same campus `/24` NAT when `verify_rpm_limit == 0` (default):
    let dummy_proof = [0_u8; SEALED_TELEMETRY_LEN];
    for _ in 0..100 {
        assert_eq!(
            engine.verify_submission(
                &master,
                &ChallengeSubmission {
                    challenge_token: String::from("rogue-campus-script"),
                    sealed_proof: dummy_proof,
                },
                nat_safe_ctx,
            ),
            ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidToken)
        );
    }
    for _ in 0..60 {
        let student_chal = engine.issue_challenge(&master, now_ms, GateLevel::Silent, proto);
        let student_sealed = silkgate_proto::vm::seal_probe_telemetry(
            &student_chal.opcode_map,
            &student_chal.program,
            student_chal.stream_mask_key,
            VmInputs {
                nonce: student_chal.nonce,
                probe_flags: 0,
                worker_xor_digest: 0,
                webgl_renderer_hash: 0x2222,
                webgl_float_packed: clean_gl,
                layout_w1_milli_px: 12_500,
                layout_w2_milli_px: 25_000,
                checkbox: None,
            },
        );
        assert!(matches!(
            engine.verify_submission(
                &master,
                &ChallengeSubmission {
                    challenge_token: student_chal.challenge_token,
                    sealed_proof: student_sealed,
                },
                nat_safe_ctx,
            ),
            ChallengeOutcome::PassMintCookie { .. }
        ));
    }
}
