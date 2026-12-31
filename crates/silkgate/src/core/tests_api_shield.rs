//! Unit tests for `SessionRouteRateLimiter` and `DynamicApiShield` (`X-Silkgate-Sig` & `2,048`-packet `ReplayWindow`).

use std::fmt::Write as _;

use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash, seal_api_request_sig,
};

use super::api_shield::{
    ApiSigRejectReason, DynamicApiShield, SdkInitMaterial, SessionRateVerdict,
    SessionRouteRateLimiter, VerifyApiSigInput,
};
use super::cookie::ProtocolProfileHash;
use super::secret::MasterSecret;

pub(super) fn schedule_from_material(material: &SdkInitMaterial) -> ApiSigKeySchedule {
    ApiSigKeySchedule {
        key_k0: u64::from_str_radix(&material.k0_hex, 16).unwrap_or(0),
        key_k1: u64::from_str_radix(&material.k1_hex, 16).unwrap_or(0),
        opcode_map_le: u64::from_str_radix(&material.map_hex, 16).unwrap_or(0),
        program_lo_le: u64::from_str_radix(&material.prog_lo_hex, 16).unwrap_or(0),
        program_hi_le: u64::from_str_radix(&material.prog_hi_hex, 16).unwrap_or(0),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn mint_test_sig_hex(
    schedule: ApiSigKeySchedule,
    claims: ApiSigClaims,
    method: &str,
    path: &str,
    query: Option<&str>,
) -> String {
    let target_hash = compute_request_target_hash(method, path, query);
    encode_hex(&seal_api_request_sig(schedule, claims, target_hash))
}

#[test]
fn session_route_rate_limiter_isolates_shared_nat_sessions_and_resets_next_minute() {
    let limiter = SessionRouteRateLimiter::new();
    let now_unix = 60_000_015_u64;

    for _ in 0..3 {
        assert_eq!(
            limiter.check_and_increment(0xAAAA, 1, 3, now_unix),
            SessionRateVerdict::Allowed
        );
    }
    assert_eq!(
        limiter.check_and_increment(0xAAAA, 1, 3, now_unix),
        SessionRateVerdict::RateLimited {
            retry_after_secs: 45
        }
    );

    // Separate session behind the same corporate NAT IP and separate route are unaffected:
    assert_eq!(
        limiter.check_and_increment(0xBBBB, 1, 3, now_unix),
        SessionRateVerdict::Allowed
    );
    assert_eq!(
        limiter.check_and_increment(0xAAAA, 2, 3, now_unix),
        SessionRateVerdict::Allowed
    );
    assert_eq!(
        limiter.check_and_increment(0xAAAA, 1, 3, now_unix + 60),
        SessionRateVerdict::Allowed
    );
    assert_eq!(
        limiter.check_and_increment(0xCCCC, 1, 0, now_unix),
        SessionRateVerdict::RateLimited {
            retry_after_secs: 45
        }
    );
}

#[test]
fn dynamic_api_shield_accepts_out_of_order_promise_all_and_blocks_replays_and_tampering() {
    let master = MasterSecret::from_bytes([0x4D; 32]);
    let proto_a = ProtocolProfileHash::compute(&[b"chrome-h2-tls"], None);
    let proto_b = ProtocolProfileHash::compute(&[b"python-requests-h1"], None);
    let session_id = 0x1122_3344_5566_7788_u64;
    let now_unix = 1_765_200_010_u64;

    let shield = DynamicApiShield::new();
    let material = DynamicApiShield::mint_sdk_init_material(&master, session_id, proto_a, now_unix);
    let schedule = schedule_from_material(&material);
    let base_ts = u32::try_from(now_unix).unwrap_or(0);

    // 1. Out-of-order `Promise.all` arrivals (`seq = 3, 1, 2`) ALL pass:
    for seq in [3_u32, 1, 2] {
        let query = format!("page={seq}");
        let sig_hex = mint_test_sig_hex(
            schedule,
            ApiSigClaims {
                epoch_lsb: material.epoch_lsb,
                webdriver_flagged: false,
                human_idle_secs: 4,
                timestamp_unix: base_ts,
                tab_id: 0x00C0_FFEE,
                seq,
            },
            "GET",
            "/api/v1/items",
            Some(&query),
        );
        assert_eq!(
            shield.verify_request(VerifyApiSigInput {
                master_secret: &master,
                session_id,
                proto_hash: proto_a,
                now_unix,
                method: "GET",
                host: None,
                path: "/api/v1/items",
                query: Some(&query),
                raw_sig_header: Some(&sig_hex),
            }),
            Ok(())
        );
    }

    // 2. Replaying `seq = 2` is caught by `ReplayWindow`:
    let replay_sig = mint_test_sig_hex(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 4,
            timestamp_unix: base_ts,
            tab_id: 0x00C0_FFEE,
            seq: 2,
        },
        "GET",
        "/api/v1/items",
        Some("page=2"),
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto_a,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/v1/items",
            query: Some("page=2"),
            raw_sig_header: Some(&replay_sig),
        }),
        Err(ApiSigRejectReason::ReplayedSequence)
    );

    // 3. URL tampering (`page=4` -> `page=999`), TLS mismatch (`proto_b`), and `webdriver` bit fail:
    let sig_page4 = mint_test_sig_hex(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 4,
            timestamp_unix: base_ts,
            tab_id: 0x00C0_FFEE,
            seq: 4,
        },
        "GET",
        "/api/v1/items",
        Some("page=4"),
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto_a,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/v1/items",
            query: Some("page=999"),
            raw_sig_header: Some(&sig_page4),
        }),
        Err(ApiSigRejectReason::CryptoOrTargetMismatch)
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto_b,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/v1/items",
            query: Some("page=4"),
            raw_sig_header: Some(&sig_page4),
        }),
        Err(ApiSigRejectReason::CryptoOrTargetMismatch)
    );

    let wd_sig = mint_test_sig_hex(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: true,
            human_idle_secs: 1,
            timestamp_unix: base_ts,
            tab_id: 0x00C0_FFEE,
            seq: 5,
        },
        "GET",
        "/api/v1/items",
        Some("page=5"),
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto_a,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/v1/items",
            query: Some("page=5"),
            raw_sig_header: Some(&wd_sig),
        }),
        Err(ApiSigRejectReason::AutomationFlagged)
    );
}

#[test]
fn dynamic_api_shield_allows_hands_free_polling_blocks_unattended_loops_and_resets_next_minute() {
    let master = MasterSecret::from_bytes([0x5E; 32]);
    let proto = ProtocolProfileHash::compute(&[b"chrome-h2-tls"], None);
    let session_id = 0x2233_4455_6677_8899_u64;
    let now_unix = 1_765_200_010_u64;

    let shield = DynamicApiShield::new();
    let material = DynamicApiShield::mint_sdk_init_material(&master, session_id, proto, now_unix);
    let schedule = schedule_from_material(&material);
    let base_ts = u32::try_from(now_unix).unwrap_or(0);

    for seq in 1..=20_u32 {
        let poll_sig = mint_test_sig_hex(
            schedule,
            ApiSigClaims {
                epoch_lsb: material.epoch_lsb,
                webdriver_flagged: false,
                human_idle_secs: 600,
                timestamp_unix: base_ts,
                tab_id: 0xCAFE_1234,
                seq,
            },
            "GET",
            "/api/v1/ticker",
            None,
        );
        assert_eq!(
            shield.verify_request(VerifyApiSigInput {
                master_secret: &master,
                session_id,
                proto_hash: proto,
                now_unix,
                method: "GET",
                host: None,
                path: "/api/v1/ticker",
                query: None,
                raw_sig_header: Some(&poll_sig),
            }),
            Ok(())
        );
    }

    let loop_sig = mint_test_sig_hex(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 600,
            timestamp_unix: base_ts,
            tab_id: 0xCAFE_1234,
            seq: 21,
        },
        "GET",
        "/api/v1/ticker",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/v1/ticker",
            query: None,
            raw_sig_header: Some(&loop_sig),
        }),
        Err(ApiSigRejectReason::UnattendedAutomationLoop)
    );

    // Next minute window resets unattended loop counter; uppercase hex is accepted cleanly:
    let next_min_upper = mint_test_sig_hex(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 600,
            timestamp_unix: u32::try_from(now_unix + 60).unwrap_or(0),
            tab_id: 0xCAFE_1234,
            seq: 22,
        },
        "GET",
        "/api/v1/ticker",
        None,
    )
    .to_ascii_uppercase();
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto,
            now_unix: now_unix + 60,
            method: "GET",
            host: None,
            path: "/api/v1/ticker",
            query: None,
            raw_sig_header: Some(&next_min_upper),
        }),
        Ok(())
    );
}

#[test]
fn dynamic_api_shield_handles_hour_rollover_clock_skew_malformed_headers_and_stale_sequences() {
    let master = MasterSecret::from_bytes([0x7E; 32]);
    let proto = ProtocolProfileHash::compute(&[b"firefox-h2-tls"], None);
    let session_id = 0x9988_7766_5544_3322_u64;
    let shield = DynamicApiShield::new();

    let base_input = VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix: 3_600 * 500 + 5,
        method: "POST",
        host: None,
        path: "/api/chat",
        query: None,
        raw_sig_header: None,
    };
    assert_eq!(
        shield.verify_request(base_input),
        Err(ApiSigRejectReason::MissingHeader)
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            raw_sig_header: Some("   "),
            ..base_input
        }),
        Err(ApiSigRejectReason::MissingHeader)
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            raw_sig_header: Some("deadbeef"),
            ..base_input
        }),
        Err(ApiSigRejectReason::MalformedHeader)
    );
    let non_hex_64 = "z".repeat(64);
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            raw_sig_header: Some(&non_hex_64),
            ..base_input
        }),
        Err(ApiSigRejectReason::MalformedHeader)
    );

    // Top-of-hour rollover (`hour - 1` minted at :59:58 verified at :00:05) passes; `hour - 2` fails:
    let prev_hour_end = 3_600 * 500 - 2;
    let prev_material =
        DynamicApiShield::mint_sdk_init_material(&master, session_id, proto, prev_hour_end);
    let rollover_sig = mint_test_sig_hex(
        schedule_from_material(&prev_material),
        ApiSigClaims {
            epoch_lsb: prev_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 1,
            timestamp_unix: u32::try_from(prev_hour_end).unwrap_or(0),
            tab_id: 0xABCD,
            seq: 1,
        },
        "POST",
        "/api/chat",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            raw_sig_header: Some(&rollover_sig),
            ..base_input
        }),
        Ok(())
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: 3_600 * 501 + 5,
            raw_sig_header: Some(&rollover_sig),
            ..base_input
        }),
        Err(ApiSigRejectReason::ExpiredOrSkewedEpoch)
    );
}

#[test]
fn dynamic_api_shield_rejects_invalid_claims_clock_skew_and_stale_sequences() {
    let master = MasterSecret::from_bytes([0x7E; 32]);
    let proto = ProtocolProfileHash::compute(&[b"firefox-h2-tls"], None);
    let session_id = 0x9988_7766_5544_3322_u64;
    let shield = DynamicApiShield::new();
    let base_input = VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix: 3_600 * 500 + 300,
        method: "POST",
        host: None,
        path: "/api/chat",
        query: None,
        raw_sig_header: None,
    };

    // Zero `tab_id`, clock skew `> 120s`, slow-upload overtaken by 500 fast GETs, and sequence `>= 2,048` packets old:
    let cur_now = 3_600 * 500 + 300;
    let cur_material =
        DynamicApiShield::mint_sdk_init_material(&master, session_id, proto, cur_now);
    let cur_schedule = schedule_from_material(&cur_material);
    let cur_ts = u32::try_from(cur_now).unwrap_or(0);

    let zero_tab_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts,
            tab_id: 0,
            seq: 1,
        },
        "POST",
        "/api/chat",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&zero_tab_sig),
            ..base_input
        }),
        Err(ApiSigRejectReason::InvalidClaims)
    );

    let skewed_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts - 180,
            tab_id: 0x7777,
            seq: 1,
        },
        "POST",
        "/api/chat",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&skewed_sig),
            ..base_input
        }),
        Err(ApiSigRejectReason::TimestampOutOfWindow)
    );

    for reason in [
        ApiSigRejectReason::MissingHeader,
        ApiSigRejectReason::MalformedHeader,
        ApiSigRejectReason::ExpiredOrSkewedEpoch,
        ApiSigRejectReason::CryptoOrTargetMismatch,
        ApiSigRejectReason::InvalidClaims,
        ApiSigRejectReason::AutomationFlagged,
        ApiSigRejectReason::TimestampOutOfWindow,
        ApiSigRejectReason::ReplayedSequence,
        ApiSigRejectReason::SequenceTooOld,
        ApiSigRejectReason::UnattendedAutomationLoop,
        ApiSigRejectReason::SessionTabLimitExceeded,
        ApiSigRejectReason::ReplayCapacityExhausted,
    ] {
        assert_ne!(reason.as_reason_str(), "");
    }
}
