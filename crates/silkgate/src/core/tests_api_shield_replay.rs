//! Per-session tab isolation, clock-skew expiry reclamation, and `2,048`-packet out-of-order
//! sliding `ReplayWindow` unit tests for `DynamicApiShield`.

use silkgate_proto::api_sig::ApiSigClaims;

use super::api_shield::{ApiSigRejectReason, DynamicApiShield, VerifyApiSigInput};
use super::cookie::ProtocolProfileHash;
use super::secret::MasterSecret;
use super::tests_api_shield::{mint_test_sig_hex, schedule_from_material};

#[test]
fn per_session_tab_cap_isolates_sessions_preserves_replay_state_and_reclaims_after_300s() {
    let master = MasterSecret::from_bytes([0x6F; 32]);
    let proto = ProtocolProfileHash::compute(&[b"chrome-h2-tls"], None);
    let abuser_session = 0xAAAA_0001_u64;
    let coworker_session = 0xBBBB_0002_u64;
    let shield = DynamicApiShield::new();
    let base_now = 3_600 * 600 + 400;
    let abuser_mat =
        DynamicApiShield::mint_sdk_init_material(&master, abuser_session, proto, base_now);
    let abuser_sched = schedule_from_material(&abuser_mat);
    let coworker_mat =
        DynamicApiShield::mint_sdk_init_material(&master, coworker_session, proto, base_now);
    let coworker_sched = schedule_from_material(&coworker_mat);
    let base_ts = u32::try_from(base_now).unwrap_or(0);
    let check_sig = |session_id: u64, now_unix: u64, sig: &str| {
        shield.verify_request(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash: proto,
            now_unix,
            method: "GET",
            host: None,
            path: "/api/items",
            query: None,
            raw_sig_header: Some(sig),
        })
    };

    let mut first_tab_sig = String::new();
    for tab_id in 1..=32_u32 {
        let sig = mint_test_sig_hex(
            abuser_sched,
            ApiSigClaims {
                epoch_lsb: abuser_mat.epoch_lsb,
                webdriver_flagged: false,
                human_idle_secs: 0,
                timestamp_unix: base_ts,
                tab_id,
                seq: 1,
            },
            "GET",
            "/api/items",
            None,
        );
        if tab_id == 1 {
            first_tab_sig.clone_from(&sig);
        }
        assert_eq!(check_sig(abuser_session, base_now, &sig), Ok(()));
    }

    // 33rd `tab_id` on `abuser_session` fails closed WITHOUT evicting `tab_id = 1` or affecting `coworker_session`:
    let overflow_sig = mint_test_sig_hex(
        abuser_sched,
        ApiSigClaims {
            epoch_lsb: abuser_mat.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: base_ts,
            tab_id: 33,
            seq: 1,
        },
        "GET",
        "/api/items",
        None,
    );
    assert_eq!(
        check_sig(abuser_session, base_now, &overflow_sig),
        Err(ApiSigRejectReason::SessionTabLimitExceeded)
    );
    assert_eq!(
        check_sig(abuser_session, base_now, &first_tab_sig),
        Err(ApiSigRejectReason::ReplayedSequence)
    );

    let coworker_sig = mint_test_sig_hex(
        coworker_sched,
        ApiSigClaims {
            epoch_lsb: coworker_mat.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: base_ts,
            tab_id: 1,
            seq: 1,
        },
        "GET",
        "/api/items",
        None,
    );
    assert_eq!(check_sig(coworker_session, base_now, &coworker_sig), Ok(()));

    // After `> 300s` idle horizon (`+301s`), expired tabs are reclaimed and a fresh/returning tab can resume at any `seq > 0`:
    let resumed_now = base_now + 301;
    let resumed_mat =
        DynamicApiShield::mint_sdk_init_material(&master, abuser_session, proto, resumed_now);
    let resumed_sched = schedule_from_material(&resumed_mat);
    let resumed_sig = mint_test_sig_hex(
        resumed_sched,
        ApiSigClaims {
            epoch_lsb: resumed_mat.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: u32::try_from(resumed_now).unwrap_or(0),
            tab_id: 33,
            seq: 42,
        },
        "GET",
        "/api/items",
        None,
    );
    assert_eq!(check_sig(abuser_session, resumed_now, &resumed_sig), Ok(()));
}

#[test]
fn dynamic_api_shield_tolerates_slow_post_overtaken_by_500_gets_and_rejects_past_2048_horizon() {
    let master = MasterSecret::from_bytes([0x7E; 32]);
    let proto = ProtocolProfileHash::compute(&[b"firefox-h2-tls"], None);
    let session_id = 0x9988_7766_5544_3322_u64;
    let shield = DynamicApiShield::new();
    let cur_now = 3_600 * 500 + 300;
    let cur_material =
        DynamicApiShield::mint_sdk_init_material(&master, session_id, proto, cur_now);
    let cur_schedule = schedule_from_material(&cur_material);
    let cur_ts = u32::try_from(cur_now).unwrap_or(0);
    let base_input = VerifyApiSigInput {
        master_secret: &master,
        session_id,
        proto_hash: proto,
        now_unix: cur_now,
        method: "POST",
        host: None,
        path: "/api/chat",
        query: None,
        raw_sig_header: None,
    };

    // Simulate slow `POST` (`seq = 1`, buffered 1.5s by Nginx) overtaken by 500 concurrent fast requests (`seq = 501` arrives first):
    let fast_501_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts,
            tab_id: 0x8888,
            seq: 501,
        },
        "GET",
        "/api/chat",
        None,
    );
    let delayed_post_1_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts,
            tab_id: 0x8888,
            seq: 1,
        },
        "POST",
        "/api/chat",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            method: "GET",
            raw_sig_header: Some(&fast_501_sig),
            ..base_input
        }),
        Ok(())
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&delayed_post_1_sig),
            ..base_input
        }),
        Ok(())
    );
    // Replaying `seq = 1` a second time is STILL deterministically blocked:
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&delayed_post_1_sig),
            ..base_input
        }),
        Err(ApiSigRejectReason::ReplayedSequence)
    );

    // Advancing past the `2,048`-packet RFC 6479 horizon rejects stale packets (`2_500 - 20 >= 2_048`):
    let high_seq_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts,
            tab_id: 0x8888,
            seq: 2_500,
        },
        "POST",
        "/api/chat",
        None,
    );
    let stale_seq_sig = mint_test_sig_hex(
        cur_schedule,
        ApiSigClaims {
            epoch_lsb: cur_material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 0,
            timestamp_unix: cur_ts,
            tab_id: 0x8888,
            seq: 20,
        },
        "POST",
        "/api/chat",
        None,
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&high_seq_sig),
            ..base_input
        }),
        Ok(())
    );
    assert_eq!(
        shield.verify_request(VerifyApiSigInput {
            now_unix: cur_now,
            raw_sig_header: Some(&stale_seq_sig),
            ..base_input
        }),
        Err(ApiSigRejectReason::SequenceTooOld)
    );
}
