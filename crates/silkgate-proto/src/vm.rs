//! `#![no_std]` polymorphic micro-VM bytecode generator, ARX sponge, Checkbox `PoW` puzzle, and 64-byte sealer.

use super::wire::{CheckboxTelemetry, SEALED_TELEMETRY_LEN, SealedProbeTelemetry};

/// Number of canonical opcodes in the micro-VM instruction set.
pub const OPCODE_COUNT: usize = 8;

/// Fixed instruction length of each hourly polymorphic micro-VM program.
pub const VM_PROGRAM_LEN: usize = 16;

/// Canonical micro-VM operations before per-instance hourly opcode permutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CanonicalOpcode {
    /// Fold the server challenge nonce with golden-ratio ARX diffusion.
    FoldNonce = 0,
    /// Fold internal probe bitflags and `WebGL` `4x4` shader/float precision word.
    FoldFlagsAndPrecision = 1,
    /// Fold `Window` vs. `WebWorker` (`navigator` + `OffscreenCanvas`) XOR consistency digest.
    FoldWorkerXor = 2,
    /// Fold `WebGL` renderer & `4x4` shader pixel residual digest.
    FoldWebGlRenderer = 3,
    /// Fold C++ Flexbox `w1`/`w2` sub-pixel milli-pixel measurements.
    FoldLayoutGeometry = 4,
    /// Fold WASM-sealed Level 2 Checkbox physical telemetry (`24 bytes`).
    FoldCheckboxPhysics = 5,
    /// Apply a `SplitMix64` non-linear avalanche & lane permutation round.
    PermuteAndAvalanche = 6,
    /// Finalize accumulator with domain-separation constant.
    SealDigest = 7,
}

/// Raw browser probe + optional Level 2 Checkbox measurements fed into the polymorphic micro-VM sponge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmInputs {
    /// One-time 64-bit challenge nonce issued by the server.
    pub nonce: u64,
    /// Internal 32-bit [`super::wire::ProbeFlags`] bitmask.
    pub probe_flags: u32,
    /// XOR residual between `Window` and `Blob WebWorker` (`navigator` + `OffscreenCanvas`) descriptors.
    pub worker_xor_digest: u32,
    /// Combined `FNV-1a` digest of `WebGL` renderer string and `4x4` shader `readPixels` float residuals.
    pub webgl_renderer_hash: u32,
    /// Packed `WebGL` `4x4` shader status & `HIGH_FLOAT` precision descriptor.
    pub webgl_float_packed: u32,
    /// Measured C++ Flexbox `flex: 1` width in milli-pixels.
    pub layout_w1_milli_px: u32,
    /// Measured C++ Flexbox `flex: 2` width in milli-pixels.
    pub layout_w2_milli_px: u32,
    /// Optional physical checkbox telemetry sealed directly inside WASM.
    pub checkbox: Option<CheckboxTelemetry>,
}

/// Deterministic `SplitMix64` PRNG step (`const fn` for both compile-time and runtime keystreams).
#[must_use]
pub const fn splitmix64_next(state: u64) -> (u64, u64) {
    let next = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = next;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (next, z ^ (z >> 31))
}

/// Compile-time `SplitMix64` stream cipher so `.wasm` `.rodata` contains zero plaintext probe strings.
#[must_use]
pub const fn encrypt_const_bytes<const N: usize>(plain: &[u8; N], key: u64) -> [u8; N] {
    let mut out = [0_u8; N];
    let mut state = key;
    let mut idx = 0_usize;
    let mut mask_word = 0_u64;
    while idx < N {
        if idx.is_multiple_of(8) {
            let (next_state, word) = splitmix64_next(state);
            state = next_state;
            mask_word = word;
        }
        let shift = (idx & 7) * 8;
        #[expect(
            clippy::indexing_slicing,
            reason = "const fn loop strictly bounded by idx < N on fixed-size arrays"
        )]
        {
            out[idx] = plain[idx] ^ (((mask_word >> shift) & 0xFF) as u8);
        }
        idx += 1;
    }
    out
}

/// Derives an hourly permuted 8-byte opcode map and 16-byte program from a secret 64-bit seed.
#[must_use]
pub fn derive_hourly_vm_spec(hourly_seed: u64) -> ([u8; OPCODE_COUNT], [u8; VM_PROGRAM_LEN]) {
    let mut map = [0_u8, 1, 2, 3, 4, 5, 6, 7];
    let mut rng_state = hourly_seed ^ 0x5347_564D_3230_3236;

    let mut idx = OPCODE_COUNT;
    while idx > 1 {
        idx -= 1;
        let (next_state, rand_val) = splitmix64_next(rng_state);
        rng_state = next_state;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "modulo idx+1 (<= 8) always fits in usize"
        )]
        let swap_idx = (rand_val % ((idx as u64) + 1)) as usize;
        map.swap(idx, swap_idx);
    }

    let mut program = [0_u8; VM_PROGRAM_LEN];
    for (step, slot) in program.iter_mut().enumerate() {
        let (next_state, rand_val) = splitmix64_next(rng_state);
        rng_state = next_state;
        let canonical = match step {
            0 => CanonicalOpcode::FoldNonce as u8,
            1 => CanonicalOpcode::FoldFlagsAndPrecision as u8,
            2 => CanonicalOpcode::FoldWorkerXor as u8,
            3 => CanonicalOpcode::FoldWebGlRenderer as u8,
            4 => CanonicalOpcode::FoldLayoutGeometry as u8,
            5 => CanonicalOpcode::FoldCheckboxPhysics as u8,
            15 => CanonicalOpcode::SealDigest as u8,
            _ => u8::try_from(rand_val % 7).unwrap_or(0),
        };
        let mut wire_code = 0_u8;
        for (wire_idx, &mapped_canonical) in map.iter().enumerate() {
            if mapped_canonical == canonical {
                #[expect(clippy::cast_possible_truncation, reason = "wire_idx < 8 fits in u8")]
                {
                    wire_code = wire_idx as u8;
                }
            }
        }
        *slot = wire_code;
    }

    (map, program)
}

/// Leading zero bits required on the Level 2 Checkbox asymmetric preimage puzzle (`17 bits` = `131,072` avg trials).
///
/// Never executed on Level 1 `Silent` traffic; pre-computed asynchronously while the visitor visually locates
/// and clicks the Level 2 Checkbox (`0 ms` perceived human delay, `131,072:1` client-to-server CPU asymmetry).
pub const CHECKBOX_POW_ZERO_BITS: u32 = 17;

/// Computes an 8-round non-linear 64-bit ARX/SplitMix64 preimage digest bound to `(nonce, opcode_map, pow_nonce)`.
#[must_use]
pub const fn checkbox_pow_digest(
    nonce: u64,
    opcode_map: &[u8; OPCODE_COUNT],
    pow_nonce: u32,
) -> u64 {
    let map_word = u64::from_le_bytes(*opcode_map);
    let mut state = nonce
        ^ map_word.rotate_left(29)
        ^ (pow_nonce as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0x5347_4342_504F_5732;
    let mut round = 0_u32;
    while round < 8 {
        let (next_state, mixed) =
            splitmix64_next(state.rotate_left(17).wrapping_add(
                (pow_nonce as u64) ^ (round as u64).wrapping_mul(0x517C_C1B7_2722_0A95),
            ));
        state = next_state ^ mixed;
        round += 1;
    }
    state
}

/// Verifies a Level 2 Checkbox asymmetric preimage `pow_nonce` in `O(1)` (`~5 ns`, 1 digest evaluation).
#[must_use]
pub const fn verify_checkbox_pow(
    nonce: u64,
    opcode_map: &[u8; OPCODE_COUNT],
    pow_nonce: u32,
) -> bool {
    checkbox_pow_digest(nonce, opcode_map, pow_nonce).leading_zeros() >= CHECKBOX_POW_ZERO_BITS
}

/// Searches for the smallest `pow_nonce` satisfying [`verify_checkbox_pow`] for `(nonce, opcode_map)`.
#[must_use]
pub const fn solve_checkbox_pow(nonce: u64, opcode_map: &[u8; OPCODE_COUNT]) -> u32 {
    let mut candidate = 0_u32;
    loop {
        if verify_checkbox_pow(nonce, opcode_map, candidate) {
            return candidate;
        }
        let Some(next) = candidate.checked_add(1) else {
            return u32::MAX;
        };
        candidate = next;
    }
}

/// Folds the 32-byte packed checkbox telemetry frame into a single 64-bit word for micro-VM absorption.
#[must_use]
fn checkbox_sponge_word(inputs: VmInputs) -> u64 {
    let body = SealedProbeTelemetry::pack_authenticated_body(
        inputs.probe_flags,
        inputs.worker_xor_digest,
        inputs.webgl_renderer_hash,
        inputs.webgl_float_packed,
        inputs.layout_w1_milli_px,
        inputs.layout_w2_milli_px,
        inputs.checkbox,
    );
    let mut word = 0x517C_C1B7_2722_0A95_u64;
    if let Some(checkbox_bytes) = body.last_chunk::<32>() {
        for &lane in checkbox_bytes.as_chunks::<8>().0 {
            word = splitmix64_next(word ^ u64::from_le_bytes(lane)).1;
        }
    }
    word
}

/// Executes the polymorphic micro-VM identically inside `#![no_std]` WASM and the server verifier.
#[must_use]
pub fn execute_micro_vm(
    opcode_map: &[u8; OPCODE_COUNT],
    program: &[u8; VM_PROGRAM_LEN],
    inputs: VmInputs,
) -> u64 {
    let mut accumulator = inputs.nonce ^ 0xA5A5_5A5A_F0F0_0F0F;
    let packed_flags_and_precision =
        (u64::from(inputs.webgl_float_packed) << 32) | u64::from(inputs.probe_flags);
    let packed_layout =
        (u64::from(inputs.layout_w2_milli_px) << 32) | u64::from(inputs.layout_w1_milli_px);
    let checkbox_digest = checkbox_sponge_word(inputs);

    for (step, &wire_opcode) in program.iter().enumerate() {
        let canonical = opcode_map
            .get(usize::from(wire_opcode & 0x07))
            .copied()
            .unwrap_or(CanonicalOpcode::PermuteAndAvalanche as u8);
        let step_salt = (step as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);

        accumulator = match canonical {
            0 => accumulator
                .wrapping_add(inputs.nonce ^ step_salt)
                .rotate_left(17)
                .wrapping_mul(0x94D0_49BB_1331_11EB),
            1 => (accumulator ^ packed_flags_and_precision.wrapping_mul(0xBF58_476D_1CE4_E5B9))
                .rotate_left(23),
            2 => accumulator
                .wrapping_add(u64::from(inputs.worker_xor_digest) ^ step_salt)
                .rotate_left(13),
            3 => (accumulator ^ u64::from(inputs.webgl_renderer_hash).rotate_left(19))
                .wrapping_add(step_salt),
            4 => accumulator
                .wrapping_mul(0x2545_F491_4F6C_DD1D)
                .wrapping_add(packed_layout ^ step_salt),
            5 => splitmix64_next(accumulator ^ checkbox_digest ^ step_salt).1,
            6 => {
                splitmix64_next(
                    (accumulator.rotate_left(31) ^ accumulator.rotate_right(11))
                        .wrapping_add(step_salt),
                )
                .1
            }
            _ => {
                splitmix64_next(
                    accumulator ^ inputs.nonce ^ checkbox_digest ^ 0x5349_4C4B_4741_5445,
                )
                .1
            }
        };
    }

    accumulator
}

/// Applies an in-place symmetric `SplitMix64` XOR keystream mask to `buffer`.
pub fn apply_stream_mask(buffer: &mut [u8], key: u64) {
    let mut state = key;
    let (blocks, remainder) = buffer.as_chunks_mut::<8>();
    for block in blocks {
        let (next_state, mask_word) = splitmix64_next(state);
        state = next_state;
        let mask_bytes = mask_word.to_le_bytes();
        for (byte, &mask) in block.iter_mut().zip(&mask_bytes) {
            *byte ^= mask;
        }
    }
    if !remainder.is_empty() {
        let (_, mask_word) = splitmix64_next(state);
        let mask_bytes = mask_word.to_le_bytes();
        for (byte, &mask) in remainder.iter_mut().zip(&mask_bytes) {
            *byte ^= mask;
        }
    }
}

/// Splits a 16-byte micro-VM program into two little-endian 64-bit register words `(lo, hi)`.
#[must_use]
pub fn split_vm_program_words(program: &[u8; VM_PROGRAM_LEN]) -> (u64, u64) {
    let program_lo = program
        .first_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);
    let program_hi = program
        .last_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);
    (program_lo, program_hi)
}

/// Reconstructs a 16-byte micro-VM program from two little-endian 64-bit register words `(lo, hi)`.
#[must_use]
pub fn join_vm_program_words(program_lo_le: u64, program_hi_le: u64) -> [u8; VM_PROGRAM_LEN] {
    let mut program = [0_u8; VM_PROGRAM_LEN];
    for (slot, word) in program
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([program_lo_le, program_hi_le])
    {
        *slot = word.to_le_bytes();
    }
    program
}

/// Derives the per-challenge 64-bit telemetry cipher seed from `(nonce, mask_key, opcode_map, program)`.
#[must_use]
pub fn derive_telemetry_cipher_key(
    nonce: u64,
    stream_mask_key: u64,
    opcode_map: &[u8; OPCODE_COUNT],
    program: &[u8; VM_PROGRAM_LEN],
) -> u64 {
    let map_word = u64::from_le_bytes(*opcode_map);
    let (program_lo, program_hi) = split_vm_program_words(program);

    let round_1 = splitmix64_next(nonce ^ stream_mask_key ^ 0x5347_5345_414C_5632).1;
    let round_2 = splitmix64_next(round_1 ^ map_word.rotate_left(19) ^ program_lo).1;
    splitmix64_next(round_2 ^ program_hi.rotate_right(11)).1
}

/// Computes `vm_tag`, packs `SealedProbeTelemetry`, and stream-encrypts all `64 bytes`.
#[must_use]
pub fn seal_probe_telemetry(
    opcode_map: &[u8; OPCODE_COUNT],
    program: &[u8; VM_PROGRAM_LEN],
    stream_mask_key: u64,
    inputs: VmInputs,
) -> [u8; SEALED_TELEMETRY_LEN] {
    let vm_tag = execute_micro_vm(opcode_map, program, inputs);
    let record = SealedProbeTelemetry {
        probe_flags: inputs.probe_flags,
        worker_xor_digest: inputs.worker_xor_digest,
        webgl_renderer_hash: inputs.webgl_renderer_hash,
        webgl_float_packed: inputs.webgl_float_packed,
        layout_w1_milli_px: inputs.layout_w1_milli_px,
        layout_w2_milli_px: inputs.layout_w2_milli_px,
        checkbox: inputs.checkbox,
        vm_tag,
    };
    let mut bytes = record.to_bytes();
    let cipher_key =
        derive_telemetry_cipher_key(inputs.nonce, stream_mask_key, opcode_map, program);
    apply_stream_mask(&mut bytes, cipher_key);
    bytes
}

/// Decrypts a `64-byte` sealed telemetry payload back into [`SealedProbeTelemetry`] (caller must verify `vm_tag`).
#[must_use]
pub fn unseal_probe_telemetry(
    mut sealed: [u8; SEALED_TELEMETRY_LEN],
    nonce: u64,
    stream_mask_key: u64,
    opcode_map: &[u8; OPCODE_COUNT],
    program: &[u8; VM_PROGRAM_LEN],
) -> SealedProbeTelemetry {
    let cipher_key = derive_telemetry_cipher_key(nonce, stream_mask_key, opcode_map, program);
    apply_stream_mask(&mut sealed, cipher_key);
    SealedProbeTelemetry::from_bytes(sealed)
}
