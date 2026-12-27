//! Unit tests for the experimental opt-in `Origin-Aware Auto-Gearbox` (`Dual-EWMA` & Schmitt trigger).

use super::gearbox::{AutoGearbox, GearboxGear, GearboxSensitivity};

#[test]
fn gearbox_disabled_by_default_and_never_escalates_on_existing_user_slowdown_or_dumb_flood() {
    let gearbox = AutoGearbox::new();

    // 1. Default `enabled = false`: even severe 5xx errors + new visitor flood NEVER escalates.
    for sec in 1_000..1_015_u64 {
        for _ in 0..5 {
            gearbox.record_origin_sample(sec, 400_000, true);
            gearbox.record_new_visitor_event(sec);
        }
        assert_eq!(
            gearbox.effective_gear(false, GearboxSensitivity::Balanced, sec + 1),
            GearboxGear::Normal
        );
    }
    assert_eq!(gearbox.snapshot().auto_escalations_total, 0);

    // 2. Warm up a clean `AutoGearbox` (`enabled = true`) with 120 healthy 30ms origin samples:
    let active = AutoGearbox::new();
    for sec in 2_000..2_015_u64 {
        for _ in 0..10 {
            active.record_origin_sample(sec, 30_000, false);
            active.record_existing_human_hit(sec);
        }
        let _ = active.effective_gear(true, GearboxSensitivity::Balanced, sec + 1);
    }

    // 3. Negative Case A — Origin slows down 10x (300ms) due to existing cookie users / DB backup,
    //    with zero new-visitor surge at the gate -> MUST remain `D1 Normal`!
    for sec in 2_015..2_025_u64 {
        for _ in 0..10 {
            active.record_origin_sample(sec, 300_000, false);
            active.record_existing_human_hit(sec);
        }
        assert_eq!(
            active.effective_gear(true, GearboxSensitivity::Balanced, sec + 1),
            GearboxGear::Normal
        );
    }

    // 4. Negative Case B — Once origin is healthy (30ms, 0 errors), a massive dumb script flood
    //    (100 new challenges/sec failing WASM) MUST remain `D1 Normal` with zero collateral friction!
    for sec in 2_025..2_036_u64 {
        for _ in 0..10 {
            active.record_origin_sample(sec, 30_000, false);
            active.record_existing_human_hit(sec);
        }
        assert_eq!(
            active.effective_gear(true, GearboxSensitivity::Balanced, sec + 1),
            GearboxGear::Normal
        );
    }
    for sec in 2_036..2_052_u64 {
        for _ in 0..10 {
            active.record_origin_sample(sec, 30_000, false);
        }
        for _ in 0..100 {
            active.record_new_visitor_event(sec);
        }
        assert_eq!(
            active.effective_gear(true, GearboxSensitivity::Balanced, sec + 1),
            GearboxGear::Normal
        );
    }
}

#[test]
fn gearbox_escalates_on_joint_overload_freezes_baseline_and_recovers_via_schmitt_trigger() {
    let gearbox = AutoGearbox::new();

    // 1. Warm up steady-state baseline (~30ms latency, ~1 new visitor/sec):
    for sec in 5_000..5_015_u64 {
        for _ in 0..10 {
            gearbox.record_origin_sample(sec, 30_000, false);
            gearbox.record_existing_human_hit(sec);
        }
        gearbox.record_new_visitor_event(sec);
        assert_eq!(
            gearbox.effective_gear(true, GearboxSensitivity::Balanced, sec + 1),
            GearboxGear::Normal
        );
    }
    let baseline_before_attack = gearbox.snapshot().baseline_latency_ms;
    assert!((25..=35).contains(&baseline_before_attack));

    // 2. Joint penetrating flood: origin degrades to 180ms (6x baseline) + 20% 5xx errors
    //    paired with 10 new visitors/sec (100 in 10s = 10x surge):
    let mut escalated_at_sec = None;
    for sec in 5_015..5_022_u64 {
        for idx in 0..10 {
            gearbox.record_origin_sample(sec, 180_000, idx < 2);
            gearbox.record_new_visitor_event(sec);
        }
        if gearbox.effective_gear(true, GearboxSensitivity::Balanced, sec + 1)
            == GearboxGear::Escalated
        {
            escalated_at_sec = Some(sec + 1);
            break;
        }
    }
    let trigger_sec = escalated_at_sec.unwrap_or(0);
    assert!(
        trigger_sec > 0,
        "expected joint origin overload + surge to escalate"
    );
    assert_eq!(gearbox.snapshot().auto_escalations_total, 1);

    // 3. Baseline poisoning defense: continuing overload must NOT inflate `baseline_latency_ms`!
    for sec in trigger_sec..(trigger_sec + 10) {
        for _ in 0..10 {
            gearbox.record_origin_sample(sec, 250_000, true);
            gearbox.record_new_visitor_event(sec);
        }
        let _ = gearbox.effective_gear(true, GearboxSensitivity::Balanced, sec + 1);
    }
    assert!(
        gearbox.snapshot().baseline_latency_ms <= 35,
        "baseline was poisoned during overload: {} ms",
        gearbox.snapshot().baseline_latency_ms
    );

    // 4. Schmitt-trigger hysteresis: holds during minimum 20s window, then steps back down to
    //    `Normal` after 15 consecutive healthy seconds (even if traffic goes completely quiet):
    let quiet_start = trigger_sec + 10;
    assert_eq!(
        gearbox.effective_gear(true, GearboxSensitivity::Balanced, quiet_start + 5),
        GearboxGear::Escalated
    );
    for sec in quiet_start..(quiet_start + 35) {
        let _ = gearbox.effective_gear(true, GearboxSensitivity::Balanced, sec + 1);
    }
    assert_eq!(
        gearbox.effective_gear(true, GearboxSensitivity::Balanced, quiet_start + 36),
        GearboxGear::Normal
    );

    // 5. Immediate hot-disable reset: if operator turns `enabled = false` mid-escalation, resets in 0ms:
    for sec in 6_000..6_008_u64 {
        for _ in 0..10 {
            gearbox.record_origin_sample(sec, 200_000, true);
            gearbox.record_new_visitor_event(sec);
        }
        let _ = gearbox.effective_gear(true, GearboxSensitivity::Strict, sec + 1);
    }
    assert_eq!(gearbox.snapshot().active_gear, GearboxGear::Escalated);
    assert_eq!(
        gearbox.effective_gear(false, GearboxSensitivity::Strict, 6_009),
        GearboxGear::Normal
    );
    assert_eq!(gearbox.snapshot().active_gear, GearboxGear::Normal);
}
