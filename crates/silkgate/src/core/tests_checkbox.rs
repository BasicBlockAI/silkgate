//! Unit tests for Level 2 Checkbox asymmetric `PoW` puzzle and red-team automation vetoes.

use std::net::{IpAddr, Ipv4Addr};

use silkgate_proto::GateLevel;
use silkgate_proto::vm::{VmInputs, solve_checkbox_pow};
use silkgate_proto::wire::{CheckboxIntegrityFlags, CheckboxTelemetry, InputKind, ProbeFlags};

use super::challenge::{
    ChallengeEngine, ChallengeOutcome, ChallengeRejectReason, ChallengeSubmission,
    ChallengeVerifyContext,
};
use super::cookie::{CanonicalSubnet, ProtocolProfileHash};
use super::tests_challenge::{sample_master, submit_checkbox_with_auto_pow};

#[test]
fn checkbox_rejects_invalid_pow_preimage() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
    let now_ms = 1_760_000_000_000_u64;
    let clean_gl = u32::from_be_bytes([3, 127, 127, 23]);
    let engine = ChallengeEngine::new();
    let ctx = ChallengeVerifyContext {
        now_ms: now_ms + 300,
        proto_hash: proto,
        client_subnet: subnet,
        verify_rpm_limit: 0,
        tls_contradiction: false,
    };

    let chal_bad_pow = engine.issue_challenge(&master, now_ms, GateLevel::Checkbox, proto);
    let good_pow = solve_checkbox_pow(chal_bad_pow.nonce, &chal_bad_pow.opcode_map);
    let wrong_pow = if silkgate_proto::vm::verify_checkbox_pow(
        chal_bad_pow.nonce,
        &chal_bad_pow.opcode_map,
        good_pow.wrapping_add(1),
    ) {
        good_pow.wrapping_add(2)
    } else {
        good_pow.wrapping_add(1)
    };
    let sealed_bad_pow = silkgate_proto::vm::seal_probe_telemetry(
        &chal_bad_pow.opcode_map,
        &chal_bad_pow.program,
        chal_bad_pow.stream_mask_key,
        VmInputs {
            nonce: chal_bad_pow.nonce,
            probe_flags: 0,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0x3333,
            webgl_float_packed: clean_gl,
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: Some(CheckboxTelemetry {
                reaction_ms: 410,
                hold_ms: 68,
                hit_x_permille: 320,
                hit_y_permille: 590,
                coalesced_count: 5,
                approach_decel_score: 210,
                path_jitter_score: 75,
                integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
                pow_nonce: wrong_pow,
                input_kind: InputKind::Mouse,
                trajectory_hash: 0xAAAA_0001,
            }),
        },
    );
    assert_eq!(
        engine.verify_submission(
            &master,
            &ChallengeSubmission {
                challenge_token: chal_bad_pow.challenge_token,
                sealed_proof: sealed_bad_pow,
            },
            ctx,
        ),
        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPow)
    );
}

#[test]
fn checkbox_rejects_red_team_automation_vectors() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let subnet = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78)));
    let now_ms = 1_760_000_000_000_u64;
    let engine = ChallengeEngine::new();
    let ctx = ChallengeVerifyContext {
        now_ms: now_ms + 300,
        proto_hash: proto,
        client_subnet: subnet,
        verify_rpm_limit: 0,
        tls_contradiction: false,
    };

    let base_human_cb = CheckboxTelemetry {
        reaction_ms: 410,
        hold_ms: 68,
        hit_x_permille: 320,
        hit_y_permille: 590,
        coalesced_count: 5,
        approach_decel_score: 210,
        path_jitter_score: 75,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: 0,
        input_kind: InputKind::Mouse,
        trajectory_hash: 0,
    };

    let red_team_cases: &[(u32, u32, CheckboxTelemetry)] = &[
        (
            ProbeFlags::WEBDRIVER,
            0,
            CheckboxTelemetry {
                trajectory_hash: 0xBBBB_0001,
                ..base_human_cb
            },
        ),
        (
            ProbeFlags::WORKER_MISMATCH,
            0xDEAD,
            CheckboxTelemetry {
                trajectory_hash: 0xBBBB_0002,
                ..base_human_cb
            },
        ),
        (
            0,
            0,
            CheckboxTelemetry {
                coalesced_count: 0,
                approach_decel_score: 0,
                path_jitter_score: 0,
                hit_x_permille: 500,
                hit_y_permille: 500,
                hold_ms: 35,
                trajectory_hash: 0xBBBB_0003,
                ..base_human_cb
            },
        ),
        (
            0,
            0,
            CheckboxTelemetry {
                coalesced_count: 10,
                approach_decel_score: 0,
                path_jitter_score: 0,
                hit_x_permille: 500,
                hit_y_permille: 500,
                hold_ms: 25,
                trajectory_hash: 0xBBBB_0004,
                ..base_human_cb
            },
        ),
        (
            0,
            0,
            CheckboxTelemetry {
                input_kind: InputKind::Keyboard,
                hold_ms: 1,
                trajectory_hash: 0xBBBB_0005,
                ..base_human_cb
            },
        ),
        (
            0,
            0,
            CheckboxTelemetry {
                integrity_flags: CheckboxIntegrityFlags::PAIRED_PRESS_RELEASE,
                trajectory_hash: 0xBBBB_0006,
                ..base_human_cb
            },
        ),
    ];

    for &(flags, worker_xor, sample_cb) in red_team_cases {
        assert_eq!(
            submit_checkbox_with_auto_pow(
                &engine,
                &master,
                now_ms,
                ctx,
                flags,
                worker_xor,
                Some(sample_cb),
            ),
            ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics)
        );
    }
}
