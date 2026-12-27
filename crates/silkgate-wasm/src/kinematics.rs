//! `#![no_std]` in-WASM pointer trajectory, Fitts deceleration, curvature jitter, and hit-geometry sealer.
//!
//! Operates strictly on integer sub-pixel coordinates (`1/16 px`) with a zero-table bitwise `isqrt` so
//! `wasm32-unknown-unknown` stays compact (`<= 16 KB`) without pulling `core::num::int_sqrt` tables.

use silkgate_proto::vm::{solve_checkbox_pow, splitmix64_next};
use silkgate_proto::wire::{CheckboxIntegrityFlags, CheckboxTelemetry, InputKind};

const FNV1A_64_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01B3;
const OUT_OF_BOUNDS_PERMILLE: u16 = 2_000;

#[derive(Debug, Clone, Copy)]
struct TrajectoryState {
    coalesced_count: u32,
    first_speed_subpx: u32,
    last_speed_subpx: u32,
    prev_horiz_subpx: i32,
    prev_vert_subpx: i32,
    prev_step_horiz: i32,
    prev_step_vert: i32,
    jitter_sub32: u64,
    digest: u64,
}

impl TrajectoryState {
    const fn fresh() -> Self {
        Self {
            coalesced_count: 0,
            first_speed_subpx: 0,
            last_speed_subpx: 0,
            prev_horiz_subpx: 0,
            prev_vert_subpx: 0,
            prev_step_horiz: 0,
            prev_step_vert: 0,
            jitter_sub32: 0,
            digest: FNV1A_64_OFFSET,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StagedCheckbox {
    reaction_ms: u32,
    hold_ms: u32,
    hit_x_permille: u16,
    hit_y_permille: u16,
    coalesced_count: u16,
    approach_decel_score: u16,
    path_jitter_score: u16,
    integrity_flags: u16,
    input_kind: InputKind,
    trajectory_hash: u64,
}

#[cfg(target_arch = "wasm32")]
mod store {
    use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use silkgate_proto::wire::InputKind;

    use super::{FNV1A_64_OFFSET, StagedCheckbox, TrajectoryState};

    static COUNT: AtomicU32 = AtomicU32::new(0);
    static FIRST_SPEED: AtomicU32 = AtomicU32::new(0);
    static LAST_SPEED: AtomicU32 = AtomicU32::new(0);
    static PREV_H: AtomicI32 = AtomicI32::new(0);
    static PREV_V: AtomicI32 = AtomicI32::new(0);
    static PREV_DH: AtomicI32 = AtomicI32::new(0);
    static PREV_DV: AtomicI32 = AtomicI32::new(0);
    static JITTER_LO: AtomicU32 = AtomicU32::new(0);
    static JITTER_HI: AtomicU32 = AtomicU32::new(0);
    static DIGEST_LO: AtomicU32 = AtomicU32::new(0);
    static DIGEST_HI: AtomicU32 = AtomicU32::new(0);

    static STAGED_KIND: AtomicU32 = AtomicU32::new(0);
    static STAGED_REACTION: AtomicU32 = AtomicU32::new(0);
    static STAGED_HOLD: AtomicU32 = AtomicU32::new(0);
    static STAGED_HIT: AtomicU32 = AtomicU32::new(0);
    static STAGED_MOTION: AtomicU32 = AtomicU32::new(0);
    static STAGED_JF: AtomicU32 = AtomicU32::new(0);
    static STAGED_HASH_LO: AtomicU32 = AtomicU32::new(0);
    static STAGED_HASH_HI: AtomicU32 = AtomicU32::new(0);

    const fn split_u32(word: u32) -> (u16, u16) {
        ((word >> 16) as u16, (word & 0xFFFF) as u16)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional 64-bit split across paired 32-bit wasm32 atomics"
    )]
    pub(super) fn write_state(state: TrajectoryState) {
        COUNT.store(state.coalesced_count, Ordering::Relaxed);
        FIRST_SPEED.store(state.first_speed_subpx, Ordering::Relaxed);
        LAST_SPEED.store(state.last_speed_subpx, Ordering::Relaxed);
        PREV_H.store(state.prev_horiz_subpx, Ordering::Relaxed);
        PREV_V.store(state.prev_vert_subpx, Ordering::Relaxed);
        PREV_DH.store(state.prev_step_horiz, Ordering::Relaxed);
        PREV_DV.store(state.prev_step_vert, Ordering::Relaxed);
        JITTER_LO.store(state.jitter_sub32 as u32, Ordering::Relaxed);
        JITTER_HI.store((state.jitter_sub32 >> 32) as u32, Ordering::Relaxed);
        DIGEST_LO.store(state.digest as u32, Ordering::Relaxed);
        DIGEST_HI.store((state.digest >> 32) as u32, Ordering::Relaxed);
    }

    pub(super) fn read_state() -> TrajectoryState {
        let count = COUNT.load(Ordering::Relaxed);
        let jitter_lo = u64::from(JITTER_LO.load(Ordering::Relaxed));
        let jitter_hi = u64::from(JITTER_HI.load(Ordering::Relaxed));
        let digest_lo = u64::from(DIGEST_LO.load(Ordering::Relaxed));
        let digest_hi = u64::from(DIGEST_HI.load(Ordering::Relaxed));
        let raw_digest = (digest_hi << 32) | digest_lo;
        TrajectoryState {
            coalesced_count: count,
            first_speed_subpx: FIRST_SPEED.load(Ordering::Relaxed),
            last_speed_subpx: LAST_SPEED.load(Ordering::Relaxed),
            prev_horiz_subpx: PREV_H.load(Ordering::Relaxed),
            prev_vert_subpx: PREV_V.load(Ordering::Relaxed),
            prev_step_horiz: PREV_DH.load(Ordering::Relaxed),
            prev_step_vert: PREV_DV.load(Ordering::Relaxed),
            jitter_sub32: (jitter_hi << 32) | jitter_lo,
            digest: if raw_digest == 0 {
                FNV1A_64_OFFSET
            } else {
                raw_digest
            },
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional 64-bit split across paired 32-bit wasm32 atomics"
    )]
    pub(super) fn write_staged(staged: Option<StagedCheckbox>) {
        match staged {
            None => STAGED_KIND.store(0, Ordering::Relaxed),
            Some(item) => {
                STAGED_REACTION.store(item.reaction_ms, Ordering::Relaxed);
                STAGED_HOLD.store(item.hold_ms, Ordering::Relaxed);
                STAGED_HIT.store(
                    (u32::from(item.hit_x_permille) << 16) | u32::from(item.hit_y_permille),
                    Ordering::Relaxed,
                );
                STAGED_MOTION.store(
                    (u32::from(item.coalesced_count) << 16) | u32::from(item.approach_decel_score),
                    Ordering::Relaxed,
                );
                STAGED_JF.store(
                    (u32::from(item.path_jitter_score) << 16) | u32::from(item.integrity_flags),
                    Ordering::Relaxed,
                );
                STAGED_HASH_LO.store(item.trajectory_hash as u32, Ordering::Relaxed);
                STAGED_HASH_HI.store((item.trajectory_hash >> 32) as u32, Ordering::Relaxed);
                STAGED_KIND.store(u32::from(item.input_kind as u8), Ordering::Relaxed);
            }
        }
    }

    pub(super) fn take_staged() -> Option<StagedCheckbox> {
        let kind_raw = STAGED_KIND.swap(0, Ordering::Relaxed);
        let kind_u8 = (kind_raw & 0xFF) as u8;
        let input_kind = InputKind::from_u8(kind_u8)?;
        let (horizontal_permille, vertical_permille) =
            split_u32(STAGED_HIT.load(Ordering::Relaxed));
        let (coalesced_count, approach_decel_score) =
            split_u32(STAGED_MOTION.load(Ordering::Relaxed));
        let (path_jitter_score, integrity_flags) = split_u32(STAGED_JF.load(Ordering::Relaxed));
        let hash_lo = u64::from(STAGED_HASH_LO.load(Ordering::Relaxed));
        let hash_hi = u64::from(STAGED_HASH_HI.load(Ordering::Relaxed));
        Some(StagedCheckbox {
            reaction_ms: STAGED_REACTION.load(Ordering::Relaxed),
            hold_ms: STAGED_HOLD.load(Ordering::Relaxed),
            hit_x_permille: horizontal_permille,
            hit_y_permille: vertical_permille,
            coalesced_count,
            approach_decel_score,
            path_jitter_score,
            integrity_flags,
            input_kind,
            trajectory_hash: (hash_hi << 32) | hash_lo,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod store {
    use std::cell::Cell;

    use super::{StagedCheckbox, TrajectoryState};

    thread_local! {
        static STATE: Cell<TrajectoryState> = const { Cell::new(TrajectoryState::fresh()) };
        static STAGED: Cell<Option<StagedCheckbox>> = const { Cell::new(None) };
    }

    pub(super) fn write_state(state: TrajectoryState) {
        STATE.with(|cell| cell.set(state));
    }

    pub(super) fn read_state() -> TrajectoryState {
        STATE.with(Cell::get)
    }

    pub(super) fn write_staged(staged: Option<StagedCheckbox>) {
        STAGED.with(|cell| cell.set(staged));
    }

    pub(super) fn take_staged() -> Option<StagedCheckbox> {
        STAGED.with(|cell| cell.replace(None))
    }
}

/// Compact digit-by-digit integer square root (`0` lookup tables, `~40 bytes` of WASM).
const fn compact_isqrt_u64(mut rem: u64) -> u32 {
    let mut root = 0_u64;
    let mut bit = 1_u64 << 62;
    while bit > rem {
        bit >>= 2;
    }
    while bit != 0 {
        let trial = root + bit;
        root >>= 1;
        if rem >= trial {
            rem -= trial;
            root += bit;
        }
        bit >>= 2;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "sqrt(u64) always fits in u32"
    )]
    {
        root as u32
    }
}

const fn ratio_permille_i32(offset_subpx: i32, span_subpx: i32) -> u16 {
    if offset_subpx <= 0 || span_subpx <= 0 {
        return 0;
    }
    if offset_subpx >= span_subpx {
        return 1_000;
    }
    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "0 < offset_subpx < span_subpx guarantees 0..=1_000 quotient"
    )]
    {
        let num = (offset_subpx as u64) * 1_000 + (span_subpx as u64) / 2;
        (num / (span_subpx as u64)) as u16
    }
}

pub(crate) fn reset_checkbox_trajectory() {
    store::write_state(TrajectoryState::fresh());
    store::write_staged(None);
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "delta is clamped/masked before integer conversion"
)]
pub(crate) fn record_checkbox_pointer_move(horiz_subpx16: i32, vert_subpx16: i32) {
    let horiz_clamped = horiz_subpx16.clamp(-16_000_000, 16_000_000);
    let vert_clamped = vert_subpx16.clamp(-16_000_000, 16_000_000);
    let mut state = store::read_state();

    if state.coalesced_count > 0 {
        let step_horiz = i64::from(horiz_clamped) - i64::from(state.prev_horiz_subpx);
        let step_vert = i64::from(vert_clamped) - i64::from(state.prev_vert_subpx);
        let mag_horiz = step_horiz.unsigned_abs();
        let mag_vert = step_vert.unsigned_abs();
        let dist_sq = mag_horiz
            .saturating_mul(mag_horiz)
            .saturating_add(mag_vert.saturating_mul(mag_vert));
        let speed16 = compact_isqrt_u64(dist_sq);

        if speed16 > 0 {
            if state.first_speed_subpx == 0 {
                state.first_speed_subpx = speed16;
            }
            if state.last_speed_subpx > 0 {
                let cross16 = (i64::from(state.prev_step_horiz) * step_vert
                    - i64::from(state.prev_step_vert) * step_horiz)
                    .unsigned_abs();
                let speed_diff16 = u64::from(speed16.abs_diff(state.last_speed_subpx));
                state.jitter_sub32 = state
                    .jitter_sub32
                    .saturating_add(cross16)
                    .saturating_add(speed_diff16.saturating_mul(8));
            }
            state.last_speed_subpx = speed16;
            state.prev_step_horiz = step_horiz as i32;
            state.prev_step_vert = step_vert as i32;

            let horiz_low = (step_horiz as u32) & 0xFFFF;
            let vert_high = ((step_vert as u32) & 0xFFFF) << 16;
            state.digest =
                (state.digest ^ u64::from(vert_high | horiz_low)).wrapping_mul(FNV1A_64_PRIME);
        }
    }

    state.coalesced_count = state.coalesced_count.saturating_add(1);
    state.prev_horiz_subpx = horiz_clamped;
    state.prev_vert_subpx = vert_clamped;
    store::write_state(state);
}

pub(crate) fn stage_checkbox_release(
    reaction_ms: u32,
    hold_ms: u32,
    rel_horiz_subpx16: i32,
    rel_vert_subpx16: i32,
    box_width_subpx16: i32,
    box_height_subpx16: i32,
    kind_and_flags: u32,
) {
    let state = store::read_state();
    store::write_state(TrajectoryState::fresh());

    let kind_u8 = ((kind_and_flags >> 8) & 0xFF) as u8;
    let Some(input_kind) = InputKind::from_u8(kind_u8) else {
        store::write_staged(None);
        return;
    };

    // 20px * 16 = 320 subpx, 16px * 16 = 256 subpx, 12px * 16 = 192 subpx tolerance:
    let box_valid = box_width_subpx16 >= 320 && box_height_subpx16 >= 256;

    let mut raw_flags = (kind_and_flags & 0xFF) as u16;
    if !box_valid {
        raw_flags &= !CheckboxIntegrityFlags::PAIRED_PRESS_RELEASE;
    }
    let integrity_flags = CheckboxIntegrityFlags::from_bits_truncate(raw_flags).bits();

    let mut digest = state.digest;
    let (horizontal_permille, vertical_permille) = match input_kind {
        InputKind::Keyboard => {
            digest = (digest ^ u64::from(reaction_ms)).wrapping_mul(FNV1A_64_PRIME);
            (0_u16, 0_u16)
        }
        InputKind::Mouse | InputKind::Touch => {
            let max_horiz = box_width_subpx16.saturating_add(192);
            let max_vert = box_height_subpx16.saturating_add(192);
            if !box_valid
                || rel_horiz_subpx16 < -192
                || rel_horiz_subpx16 > max_horiz
                || rel_vert_subpx16 < -192
                || rel_vert_subpx16 > max_vert
            {
                (OUT_OF_BOUNDS_PERMILLE, OUT_OF_BOUNDS_PERMILLE)
            } else {
                (
                    ratio_permille_i32(rel_horiz_subpx16, box_width_subpx16),
                    ratio_permille_i32(rel_vert_subpx16, box_height_subpx16),
                )
            }
        }
    };

    let coalesced_count = state.coalesced_count.min(65_535) as u16;
    let approach_decel_score =
        if state.first_speed_subpx > state.last_speed_subpx && state.first_speed_subpx > 0 {
            let decel_num =
                u64::from(state.first_speed_subpx - state.last_speed_subpx).saturating_mul(1_000);
            (decel_num / u64::from(state.first_speed_subpx)).min(1_000) as u16
        } else {
            0
        };
    let path_jitter_score = (state.jitter_sub32 / 32).min(1_000) as u16;

    let hit_packed = (u32::from(horizontal_permille) << 16) | u32::from(vertical_permille);
    let motion_packed = (u32::from(coalesced_count) << 16) | u32::from(approach_decel_score);
    let jitter_and_flags = (u32::from(path_jitter_score) << 16) | u32::from(integrity_flags);

    let step_1 = splitmix64_next(
        digest ^ (u64::from(hit_packed) << 32) ^ u64::from(motion_packed) ^ 0x5347_4342_5452_414A,
    )
    .1;
    let mixed_trajectory = splitmix64_next(
        step_1
            ^ (u64::from(jitter_and_flags) << 24)
            ^ (u64::from(hold_ms) << 4)
            ^ u64::from(kind_u8),
    )
    .1;

    store::write_staged(Some(StagedCheckbox {
        reaction_ms,
        hold_ms,
        hit_x_permille: horizontal_permille,
        hit_y_permille: vertical_permille,
        coalesced_count,
        approach_decel_score,
        path_jitter_score,
        integrity_flags,
        input_kind,
        trajectory_hash: if mixed_trajectory == 0 {
            1
        } else {
            mixed_trajectory
        },
    }));
}

pub(crate) fn consume_staged_checkbox(
    nonce: u64,
    opcode_map: [u8; 8],
) -> Option<CheckboxTelemetry> {
    let staged = store::take_staged()?;
    let pow_nonce = solve_checkbox_pow(nonce, &opcode_map);
    Some(CheckboxTelemetry {
        reaction_ms: staged.reaction_ms,
        hold_ms: staged.hold_ms,
        hit_x_permille: staged.hit_x_permille,
        hit_y_permille: staged.hit_y_permille,
        coalesced_count: staged.coalesced_count,
        approach_decel_score: staged.approach_decel_score,
        path_jitter_score: staged.path_jitter_score,
        integrity_flags: staged.integrity_flags,
        pow_nonce,
        input_kind: staged.input_kind,
        trajectory_hash: staged.trajectory_hash,
    })
}
