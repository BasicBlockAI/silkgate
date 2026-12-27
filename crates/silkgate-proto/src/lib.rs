//! `#![no_std]` wire types, polymorphic micro-VM, and sliding replay window shared by server and WASM.

#![no_std]

pub mod api_sig;
pub mod vm;
pub mod wire;

/// Route protection tiers enforced by the `SilkGate` gatekeeper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum GateLevel {
    /// Direct zero-overhead passthrough for exempted static or webhook routes.
    Exempt = 0,
    /// Sub-15ms silent polymorphic WASM environment inspection.
    #[default]
    Silent = 1,
    /// Accessible one-click checkbox inside a closed Shadow Root.
    Checkbox = 2,
}

/// Policy disposition applied to classified crawler traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BotAction {
    /// Allow crawler request straight to upstream origin.
    Allow = 0,
    /// Require browser WASM / Checkbox challenge verification.
    Challenge = 1,
    /// Reject request at the gateway with `HTTP 403 Forbidden`.
    Deny = 2,
}

/// Number of out-of-order concurrent packets tolerated per tab by [`ReplayWindow`] (`RFC 6479`).
pub const REPLAY_WINDOW_PACKETS: u32 = 2_048;

/// Ring-buffer word count (`(33 - 1) * 64 = 2,048` guaranteed non-aliasing lookback bits, `264 bytes`).
const REPLAY_RING_WORDS: usize = 33;
const REPLAY_RING_WORDS_U32: u32 = 33;

/// `RFC 6479` `2,048`-packet ring-bitmap sliding replay window (`272 bytes`, zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    max_seq: u32,
    words: [u64; REPLAY_RING_WORDS],
}

/// Replay check outcome for dynamic sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// Sequence number is fresh and has now been recorded.
    Accepted,
    /// Sequence number zero is reserved and invalid.
    InvalidZero,
    /// Sequence number was already consumed within the sliding window.
    Duplicate,
    /// Sequence number fell behind the `2,048`-packet sliding window horizon.
    TooOld,
}

#[inline]
const fn ring_slot_index(block: u32) -> usize {
    (block % REPLAY_RING_WORDS_U32) as usize
}

impl ReplayWindow {
    /// Creates an empty replay window before any packet has been observed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_seq: 0,
            words: [0; REPLAY_RING_WORDS],
        }
    }

    /// Returns `true` before any valid non-zero sequence number has been recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.max_seq == 0
    }

    /// Validates and records `seq` in `O(1)` time, tolerating out-of-order concurrent arrivals up to [`REPLAY_WINDOW_PACKETS`].
    pub fn check_and_mark(&mut self, seq: u32) -> ReplayVerdict {
        if seq == 0 {
            return ReplayVerdict::InvalidZero;
        }
        let new_block = seq >> 6;
        let bit_mask = 1_u64 << (seq & 63);

        if self.max_seq == 0 {
            if let Some(slot) = self.words.get_mut(ring_slot_index(new_block)) {
                *slot = bit_mask;
            }
            self.max_seq = seq;
            return ReplayVerdict::Accepted;
        }

        if seq > self.max_seq {
            let old_block = self.max_seq >> 6;
            let block_step = new_block - old_block;
            if block_step >= REPLAY_RING_WORDS_U32 {
                self.words = [0; REPLAY_RING_WORDS];
            } else {
                for step in 1..=block_step {
                    if let Some(slot) = self.words.get_mut(ring_slot_index(old_block + step)) {
                        *slot = 0;
                    }
                }
            }
            if let Some(slot) = self.words.get_mut(ring_slot_index(new_block)) {
                *slot |= bit_mask;
            }
            self.max_seq = seq;
            return ReplayVerdict::Accepted;
        }

        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_PACKETS {
            return ReplayVerdict::TooOld;
        }

        let Some(slot) = self.words.get_mut(ring_slot_index(new_block)) else {
            return ReplayVerdict::TooOld;
        };
        if (*slot & bit_mask) != 0 {
            return ReplayVerdict::Duplicate;
        }

        *slot |= bit_mask;
        ReplayVerdict::Accepted
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::api_sig::{
        ApiSigClaims, ApiSigKeySchedule, compute_api_sig_tag_128, compute_request_target_hash,
        decrypt_verified_api_sig_header, seal_api_request_sig,
    };
    use super::vm::{VmInputs, apply_stream_mask, derive_hourly_vm_spec, execute_micro_vm};
    use super::wire::ProbeFlags;
    use super::{REPLAY_WINDOW_PACKETS, ReplayVerdict, ReplayWindow};

    #[test]
    fn accepts_heavy_out_of_order_concurrent_burst_and_rejects_duplicates_across_ring_wrap() {
        let mut win = ReplayWindow::new();
        assert_eq!(win.check_and_mark(0), ReplayVerdict::InvalidZero);

        // Simulate a 300-panel dashboard where `seq = 300` jumps ahead via HTTP/2 priority before `1..=299`:
        assert_eq!(win.check_and_mark(300), ReplayVerdict::Accepted);
        for seq in (1..300_u32).rev() {
            assert_eq!(win.check_and_mark(seq), ReplayVerdict::Accepted);
            assert_eq!(win.check_and_mark(seq), ReplayVerdict::Duplicate);
        }
        assert_eq!(win.check_and_mark(300), ReplayVerdict::Duplicate);

        // Exact horizon boundary check (`max_seq = 2049`: `diff == 2048` is TooOld, `diff == 2047` is preserved):
        let mut boundary_win = ReplayWindow::new();
        assert_eq!(boundary_win.check_and_mark(1), ReplayVerdict::Accepted);
        assert_eq!(boundary_win.check_and_mark(63), ReplayVerdict::Accepted);
        assert_eq!(
            boundary_win.check_and_mark(1 + REPLAY_WINDOW_PACKETS),
            ReplayVerdict::Accepted
        );
        assert_eq!(boundary_win.check_and_mark(1), ReplayVerdict::TooOld);
        assert_eq!(boundary_win.check_and_mark(2), ReplayVerdict::Accepted);
        assert_eq!(boundary_win.check_and_mark(63), ReplayVerdict::Duplicate);

        // Full ring wraparound past `33 * 64` and near `u32::MAX`:
        assert_eq!(boundary_win.check_and_mark(5_000), ReplayVerdict::Accepted);
        assert_eq!(boundary_win.check_and_mark(2_049), ReplayVerdict::TooOld);
        assert_eq!(boundary_win.check_and_mark(3_500), ReplayVerdict::Accepted);
        assert_eq!(boundary_win.check_and_mark(3_500), ReplayVerdict::Duplicate);

        assert_eq!(
            boundary_win.check_and_mark(u32::MAX),
            ReplayVerdict::Accepted
        );
        assert_eq!(
            boundary_win.check_and_mark(u32::MAX - (REPLAY_WINDOW_PACKETS - 1)),
            ReplayVerdict::Accepted
        );
        assert_eq!(
            boundary_win.check_and_mark(u32::MAX - REPLAY_WINDOW_PACKETS),
            ReplayVerdict::TooOld
        );
    }

    #[test]
    fn replay_window_verifies_all_64_bit_alignments_backwards_staircase_and_multi_ring_leaps() {
        // 1. Sweep all 64 intra-word bit offsets (`0..64`) to prove zero off-by-one or ring-slot aliasing:
        for bit_offset in 0..64_u32 {
            let mut win = ReplayWindow::new();
            let anchor = 1 + bit_offset;
            let pre_marked = anchor + 64;
            let horizon_head = anchor + REPLAY_WINDOW_PACKETS;

            assert_eq!(win.check_and_mark(anchor), ReplayVerdict::Accepted);
            assert_eq!(win.check_and_mark(pre_marked), ReplayVerdict::Accepted);
            assert_eq!(win.check_and_mark(horizon_head), ReplayVerdict::Accepted);

            // `horizon_head - REPLAY_WINDOW_PACKETS` (`anchor`) is 1 slot past horizon -> `TooOld`:
            assert_eq!(win.check_and_mark(anchor), ReplayVerdict::TooOld);
            // `horizon_head - (REPLAY_WINDOW_PACKETS - 1)` (`anchor + 1`) is the oldest valid slot -> `Accepted`, then `Duplicate`:
            assert_eq!(win.check_and_mark(anchor + 1), ReplayVerdict::Accepted);
            assert_eq!(win.check_and_mark(anchor + 1), ReplayVerdict::Duplicate);
            // Previously marked slot in the next word (`pre_marked`) must never be forgotten:
            assert_eq!(win.check_and_mark(pre_marked), ReplayVerdict::Duplicate);
        }

        // 2. Backwards staircase across all 32 lookback words + multi-rotation leap (zero ghost bits):
        let mut stair = ReplayWindow::new();
        assert_eq!(stair.check_and_mark(10_000), ReplayVerdict::Accepted);
        let oldest_valid = 10_000 - (REPLAY_WINDOW_PACKETS - 1);
        let mut cursor = 9_999_u32;
        while cursor >= oldest_valid {
            assert_eq!(stair.check_and_mark(cursor), ReplayVerdict::Accepted);
            assert_eq!(stair.check_and_mark(cursor), ReplayVerdict::Duplicate);
            cursor -= 17;
        }
        assert_eq!(
            stair.check_and_mark(10_000 - REPLAY_WINDOW_PACKETS),
            ReplayVerdict::TooOld
        );

        // Leap across > 15 full ring rotations (`50_000`) and verify every freshly cleared ring word is clean:
        assert_eq!(stair.check_and_mark(50_000), ReplayVerdict::Accepted);
        for word_step in 1..32_u32 {
            let probe = 50_000 - word_step * 64;
            assert_eq!(stair.check_and_mark(probe), ReplayVerdict::Accepted);
            assert_eq!(stair.check_and_mark(probe), ReplayVerdict::Duplicate);
        }
    }

    #[test]
    fn polymorphic_vm_and_sealed_telemetry_round_trip_with_zero_plaintext_leak() {
        let (map_a, prog_a) = derive_hourly_vm_spec(0x1111_2222_3333_4444);
        let (map_b, prog_b) = derive_hourly_vm_spec(0x5555_6666_7777_8888);
        assert_ne!(map_a, map_b);

        let clean = VmInputs {
            nonce: 99,
            probe_flags: ProbeFlags::default().bits(),
            worker_xor_digest: 0,
            webgl_renderer_hash: 0x1234_5678,
            webgl_float_packed: u32::from_be_bytes([3, 127, 127, 23]),
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox: None,
        };
        let flagged = VmInputs {
            probe_flags: ProbeFlags::WORKER_MISMATCH,
            worker_xor_digest: 0xDEAD,
            ..clean
        };

        let digest_a = execute_micro_vm(&map_a, &prog_a, clean);
        let digest_b = execute_micro_vm(&map_b, &prog_b, clean);
        let digest_flagged = execute_micro_vm(&map_a, &prog_a, flagged);

        assert_ne!(digest_a, digest_b);
        assert_ne!(digest_a, digest_flagged);

        let sealed = super::vm::seal_probe_telemetry(&map_a, &prog_a, 0xCAFE_1234, clean);
        assert_ne!(sealed.first_chunk::<4>(), Some(&[0, 0, 0, 0]));
        let unsealed =
            super::vm::unseal_probe_telemetry(sealed, clean.nonce, 0xCAFE_1234, &map_a, &prog_a);
        assert_eq!(unsealed.probe_flags, 0);
        assert_eq!(unsealed.layout_w1_milli_px, 12_500);
        assert_eq!(unsealed.layout_w2_milli_px, 25_000);
        assert_eq!(unsealed.vm_tag, digest_a);
    }

    #[test]
    fn stream_mask_round_trips_ephemeral_strings() {
        let original = *b"navigator.webdriver";
        let mut buf = original;
        apply_stream_mask(&mut buf, 0xCAFE_BABE_1234_5678);
        assert_ne!(&buf, &original);
        apply_stream_mask(&mut buf, 0xCAFE_BABE_1234_5678);
        assert_eq!(&buf, &original);
    }

    #[test]
    fn api_sig_encrypt_then_mac_round_trips_and_detects_url_or_bit_tampering() {
        let schedule = ApiSigKeySchedule {
            key_k0: 0x0123_4567_89AB_CDEF,
            key_k1: 0xFEDC_BA98_7654_3210,
            opcode_map_le: 0x0706_0504_0302_0100,
            program_lo_le: 0x1122_3344_5566_7788,
            program_hi_le: 0x99AA_BBCC_DDEE_FF00,
        };
        let target_hash = compute_request_target_hash("post", "/api/v1/search", Some("q=rust&p=2"));
        assert_eq!(
            compute_request_target_hash("GET", "/api/v1/items", Some("page=1")),
            18_199_308_800_586_551_931_u64
        );
        assert_eq!(
            target_hash,
            compute_request_target_hash("POST", "/api/v1/search", Some("q=rust&p=2"))
        );
        assert_ne!(
            target_hash,
            compute_request_target_hash("POST", "/api/v1/search", Some("q=rust&p=3"))
        );

        let claims = ApiSigClaims {
            epoch_lsb: 0x2A,
            webdriver_flagged: false,
            human_idle_secs: 14,
            timestamp_unix: 1_765_000_123,
            tab_id: 0x90AB_CDEF,
            seq: 7,
        };
        let sealed = seal_api_request_sig(schedule, claims, target_hash);
        assert!(!sealed.windows(4).any(|w| w == 7_u32.to_le_bytes()));
        assert!(
            !sealed
                .windows(4)
                .any(|w| w == 0x90AB_CDEF_u32.to_le_bytes())
        );

        let header = *sealed.first_chunk::<16>().unwrap_or(&[0; 16]);
        let wire_tag = *sealed.last_chunk::<16>().unwrap_or(&[0; 16]);
        assert_eq!(
            compute_api_sig_tag_128(schedule, &header, target_hash),
            wire_tag
        );
        assert_ne!(
            compute_api_sig_tag_128(
                schedule,
                &header,
                compute_request_target_hash("POST", "/api/v1/search", Some("q=rust&p=3"))
            ),
            wire_tag
        );
        assert_eq!(
            decrypt_verified_api_sig_header(schedule, header),
            Some(claims)
        );
    }

    #[test]
    fn checkbox_asymmetric_pow_solves_and_binds_to_nonce_and_opcode_map() {
        let (map_a, _) = derive_hourly_vm_spec(0xABCD_EF01_2345_6789);
        let (map_b, _) = derive_hourly_vm_spec(0x9876_5432_10FE_DCBA);
        let nonce = 0xCAFE_F00D_1234_5678_u64;
        let solved = super::vm::solve_checkbox_pow(nonce, &map_a);
        assert!(super::vm::verify_checkbox_pow(nonce, &map_a, solved));
        assert!(!super::vm::verify_checkbox_pow(nonce ^ 1, &map_a, solved));
        assert!(!super::vm::verify_checkbox_pow(nonce, &map_b, solved));
    }

    #[test]
    fn wire_codecs_const_cipher_program_words_and_invalid_headers_round_trip_exhaustively() {
        assert_eq!(super::GateLevel::default(), super::GateLevel::Silent);
        assert_eq!(
            ReplayWindow::default().check_and_mark(1),
            ReplayVerdict::Accepted
        );
        assert_eq!(super::BotAction::Allow as u8, 0);
        assert_eq!(super::BotAction::Challenge as u8, 1);
        assert_eq!(super::BotAction::Deny as u8, 2);

        // `encrypt_const_bytes` round-trips cleanly via `apply_stream_mask`:
        let plain: [u8; 19] = *b"OffscreenCanvas_GL2";
        let encrypted = super::vm::encrypt_const_bytes(&plain, 0x517C_C1B7_2722_0A95);
        assert_ne!(encrypted, plain);
        let mut decrypted = encrypted;
        apply_stream_mask(&mut decrypted, 0x517C_C1B7_2722_0A95);
        assert_eq!(decrypted, plain);

        // `split_vm_program_words` and `join_vm_program_words` round-trip all 16 bytes:
        let (opcode_map, program) = derive_hourly_vm_spec(0xF00D_CAFE_DEAD_BEEF);
        let (lo, hi) = super::vm::split_vm_program_words(&program);
        assert_eq!(super::vm::join_vm_program_words(lo, hi), program);

        // `ProbeFlags`, `CheckboxIntegrityFlags`, and `SealedProbeTelemetry` across all `InputKind` variants:
        assert!(ProbeFlags::from_bits_truncate(0).is_clean());
        assert!(!ProbeFlags::from_bits_truncate(ProbeFlags::WEBDRIVER | 0xFFFF_0000).is_clean());
        assert_eq!(ProbeFlags::from_bits_truncate(0xFFFF_FFFF).bits(), 0x007F);
        assert_eq!(
            super::wire::CheckboxIntegrityFlags::from_bits_truncate(0xFFFF).bits(),
            0x0007
        );
        assert_eq!(super::wire::InputKind::from_u8(0), None);
        assert_eq!(super::wire::InputKind::from_u8(99), None);

        for kind in [
            super::wire::InputKind::Mouse,
            super::wire::InputKind::Touch,
            super::wire::InputKind::Keyboard,
        ] {
            let checkbox = super::wire::CheckboxTelemetry {
                reaction_ms: 420,
                hold_ms: 68,
                hit_x_permille: 412,
                hit_y_permille: 589,
                coalesced_count: 9,
                approach_decel_score: 310,
                path_jitter_score: 145,
                integrity_flags: super::wire::CheckboxIntegrityFlags::REQUIRED_BASE,
                pow_nonce: 12_345,
                input_kind: kind,
                trajectory_hash: 0x1122_3344_5566_7788,
            };
            let vm_inputs = VmInputs {
                nonce: 0x4242_4242,
                probe_flags: 0,
                worker_xor_digest: 0,
                webgl_renderer_hash: 0xABCD,
                webgl_float_packed: u32::from_be_bytes([3, 127, 127, 23]),
                layout_w1_milli_px: 12_500,
                layout_w2_milli_px: 25_000,
                checkbox: Some(checkbox),
            };
            let sealed =
                super::vm::seal_probe_telemetry(&opcode_map, &program, 0x9988_7766, vm_inputs);
            let unsealed = super::vm::unseal_probe_telemetry(
                sealed,
                vm_inputs.nonce,
                0x9988_7766,
                &opcode_map,
                &program,
            );
            assert_eq!(unsealed.checkbox, Some(checkbox));
        }

        // `decrypt_verified_api_sig_header` rejects corrupted wire version byte and clamps idle seconds:
        let schedule = ApiSigKeySchedule {
            key_k0: 11,
            key_k1: 22,
            opcode_map_le: 33,
            program_lo_le: 44,
            program_hi_le: 55,
        };
        assert_eq!(
            compute_request_target_hash("get", "/health", None),
            compute_request_target_hash("GET", "/health", Some(""))
        );
        let claims = ApiSigClaims {
            epoch_lsb: 7,
            webdriver_flagged: true,
            human_idle_secs: u16::MAX,
            timestamp_unix: 100,
            tab_id: 200,
            seq: 300,
        };
        let sealed_sig = seal_api_request_sig(schedule, claims, 123);
        let mut header = *sealed_sig.first_chunk::<16>().unwrap_or(&[0; 16]);
        let decoded = decrypt_verified_api_sig_header(schedule, header);
        assert!(decoded.is_some_and(|item| {
            item.webdriver_flagged && item.human_idle_secs == super::api_sig::MAX_API_SIG_IDLE_SECS
        }));
        if let Some(version_slot) = header.get_mut(1) {
            *version_slot ^= 0xFF;
        }
        assert_eq!(decrypt_verified_api_sig_header(schedule, header), None);
    }
}
