//! Browser-side `#![no_std]` WASM probe engine & 64-byte polymorphic micro-VM sealer (`<= 16 KB` on `wasm32`).

#![cfg_attr(target_arch = "wasm32", no_std)]

mod host;
mod kinematics;
mod probes;
mod strings;

use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, MAX_API_SIG_IDLE_SECS, seal_api_request_sig,
};
use silkgate_proto::vm::{join_vm_program_words, seal_probe_telemetry};

use crate::host::{
    HANDLE_GLOBAL, HANDLE_NULL, host_emit_sealed_proof, host_get, host_has_own, host_is_truthy,
    host_set_worker_script,
};
use crate::kinematics::{
    consume_staged_checkbox, record_checkbox_pointer_move, reset_checkbox_trajectory,
    stage_checkbox_release,
};
use crate::probes::collect_all_probes;
use crate::strings::{S_NAVIGATOR, S_WEBDRIVER, S_WORKER_SCRIPT, wipe_bytes, with_vault_str};

/// Decrypts the cross-thread `Blob WebWorker` (`navigator` + `OffscreenCanvas` `WebGL`) script on the WASM stack,
/// delivers it to the host `Blob` constructor, and wipes WASM linear memory before returning.
// SAFETY: Unique C-ABI WASM export taking zero pointer arguments.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(export_name = "w")]
pub extern "C" fn sg_prepare_worker() {
    with_vault_str(&S_WORKER_SCRIPT, |script_bytes| {
        host_set_worker_script(script_bytes);
    });
}

/// Clears any accumulated Level 2 pointer trajectory state inside WASM linear memory.
// SAFETY: Unique C-ABI WASM export taking zero pointer arguments.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(export_name = "r")]
pub extern "C" fn sg_cb_reset() {
    reset_checkbox_trajectory();
}

/// Folds a trusted viewport `pointermove` coordinate (`1/16 px` integer sub-pixels) into WASM accumulators.
// SAFETY: Unique C-ABI WASM export taking primitive i32 registers only.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(export_name = "m")]
pub extern "C" fn sg_cb_move(horiz_subpx16: i32, vert_subpx16: i32) {
    record_checkbox_pointer_move(horiz_subpx16, vert_subpx16);
}

/// Stages a Level 2 Checkbox release event (`Mouse`, `Touch`, or `Keyboard`) and its bounding-box hit geometry
/// (`1/16 px` integer sub-pixels) inside WASM linear memory prior to `sg_collect_and_seal`.
// SAFETY: Unique C-ABI WASM export taking primitive integer registers only.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(export_name = "t")]
pub extern "C" fn sg_cb_hit(
    reaction_ms: u32,
    hold_ms: u32,
    rel_horiz_subpx16: i32,
    rel_vert_subpx16: i32,
    box_width_subpx16: i32,
    box_height_subpx16: i32,
    kind_and_flags: u32,
) {
    stage_checkbox_release(
        reaction_ms,
        hold_ms,
        rel_horiz_subpx16,
        rel_vert_subpx16,
        box_width_subpx16,
        box_height_subpx16,
        kind_and_flags,
    );
}

/// Runs all 4 browser probes inside WASM (plus the 17-bit asymmetric Checkbox `PoW` puzzle when `sg_cb_hit`
/// was staged) and emits the encrypted `64-byte` (`128-hex`) sealed proof.
// SAFETY: Unique C-ABI WASM export taking primitive 64-bit integer registers only.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(export_name = "s")]
pub extern "C" fn sg_collect_and_seal(
    opcode_map_le: u64,
    program_lo_le: u64,
    program_hi_le: u64,
    nonce: u64,
    stream_mask_key: u64,
) {
    let opcode_map = opcode_map_le.to_le_bytes();
    let program = join_vm_program_words(program_lo_le, program_hi_le);
    let checkbox = consume_staged_checkbox(nonce, opcode_map);

    let inputs = collect_all_probes(nonce, checkbox);
    let mut sealed = seal_probe_telemetry(&opcode_map, &program, stream_mask_key, inputs);
    host_emit_sealed_proof(&sealed);
    wipe_bytes(&mut sealed);
}

/// Seals a per-request `32-byte` `X-Silkgate-Sig` token inside WASM linear memory, folding an inline
/// `navigator.webdriver` automation check and wiping both key material and output bytes before returning.
// SAFETY: Unique C-ABI WASM export taking primitive 64-bit / 32-bit integer registers only.
#[expect(
    unsafe_code,
    reason = "Edition 2024 requires unsafe attribute on WASM ABI exports"
)]
#[unsafe(no_mangle)]
pub extern "C" fn sg_sign_api_req(
    mut key_k0: u64,
    mut key_k1: u64,
    opcode_map_le: u64,
    program_lo_le: u64,
    program_hi_le: u64,
    epoch_and_idle: u32,
    timestamp_unix: u32,
    tab_id: u32,
    seq: u32,
    target_hash: u64,
) {
    let nav_handle = with_vault_str(&S_NAVIGATOR, |key| host_get(HANDLE_GLOBAL, key));
    let webdriver_flagged = nav_handle == HANDLE_NULL
        || with_vault_str(&S_WEBDRIVER, |key| {
            host_has_own(nav_handle, key) || host_is_truthy(host_get(nav_handle, key))
        });

    let epoch_lsb = u8::try_from((epoch_and_idle >> 16) & 0xFF).unwrap_or(0);
    let human_idle_secs = u16::try_from(epoch_and_idle & 0xFFFF)
        .unwrap_or(0)
        .min(MAX_API_SIG_IDLE_SECS);
    let schedule = ApiSigKeySchedule {
        key_k0,
        key_k1,
        opcode_map_le,
        program_lo_le,
        program_hi_le,
    };
    let mut sealed_sig = seal_api_request_sig(
        schedule,
        ApiSigClaims {
            epoch_lsb,
            webdriver_flagged,
            human_idle_secs,
            timestamp_unix,
            tab_id,
            seq,
        },
        target_hash,
    );
    host_emit_sealed_proof(&sealed_sig);
    wipe_bytes(&mut sealed_sig);
    let mut key_wipe = [key_k0.to_le_bytes(), key_k1.to_le_bytes()];
    wipe_bytes(key_wipe.as_flattened_mut());
    key_k0 = 0;
    key_k1 = 0;
    let _ = (key_k0, key_k1);
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn handle_wasm_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(test)]
mod tests {
    use silkgate_proto::api_sig::{
        API_SIG_RAW_LEN, ApiSigKeySchedule, compute_api_sig_tag_128, compute_request_target_hash,
        decrypt_verified_api_sig_header,
    };
    use silkgate_proto::vm::{
        VmInputs, derive_hourly_vm_spec, execute_micro_vm, split_vm_program_words,
        unseal_probe_telemetry, verify_checkbox_pow,
    };
    use silkgate_proto::wire::{CheckboxIntegrityFlags, InputKind, ProbeFlags};

    use super::host::imp::{MOCK_ENV, MockBrowserEnv};
    use super::{
        sg_cb_hit, sg_cb_move, sg_cb_reset, sg_collect_and_seal, sg_prepare_worker, sg_sign_api_req,
    };

    fn pack_spec(seed: u64) -> ([u8; 8], [u8; 16], u64, u64, u64) {
        let (map, prog) = derive_hourly_vm_spec(seed);
        let (prog_lo, prog_hi) = split_vm_program_words(&prog);
        (map, prog, u64::from_le_bytes(map), prog_lo, prog_hi)
    }

    #[test]
    fn wasm_seals_clean_browser_and_in_wasm_checkbox_kinematics() {
        MOCK_ENV.with(|e| *e.borrow_mut() = MockBrowserEnv::default());
        sg_prepare_worker();

        let worker_js = MOCK_ENV.with(|e| e.borrow().emitted_worker_script.clone());
        assert!(worker_js.windows(15).any(|w| w == b"OffscreenCanvas"));

        let (map, prog, map_le, lo_le, hi_le) = pack_spec(0xDEAD_BEEF_CAFE_F00D);
        let nonce = 0x0123_4567_89AB_CDEF_u64;
        let mask_key = 0x55AA_55AA_1234_5678_u64;
        sg_cb_reset();
        sg_collect_and_seal(map_le, lo_le, hi_le, nonce, mask_key);

        let sealed = MOCK_ENV.with(|e| e.borrow().last_sealed);
        let unsealed = unseal_probe_telemetry(sealed, nonce, mask_key, &map, &prog);

        assert_eq!(unsealed.probe_flags, 0);
        assert_eq!(unsealed.worker_xor_digest, 0);
        assert_ne!(unsealed.webgl_float_packed & (1 << 25), 0);
        assert_eq!(unsealed.layout_w1_milli_px, 12_500);
        assert_eq!(unsealed.layout_w2_milli_px, 25_000);
        assert!(unsealed.checkbox.is_none());

        // Record a curved, decelerating viewport approach into the tactile button (in 1/16px units):
        let replay_mouse_curve = || {
            sg_cb_reset();
            for &(horiz, vert) in &[
                (1920, 1440),
                (3120, 2240),
                (4000, 2912),
                (4512, 3272),
                (4696, 3376),
                (4736, 3395),
            ] {
                sg_cb_move(horiz, vert);
            }
        };
        let mouse_flags = (1_u32 << 8) | u32::from(CheckboxIntegrityFlags::REQUIRED_BASE);
        replay_mouse_curve();
        sg_cb_hit(420, 65, 1792, 384, 4800, 800, mouse_flags);
        sg_collect_and_seal(map_le, lo_le, hi_le, nonce, mask_key);

        let cb_sealed = MOCK_ENV.with(|e| e.borrow().last_sealed);
        let cb_unsealed = unseal_probe_telemetry(cb_sealed, nonce, mask_key, &map, &prog);
        assert_eq!(
            cb_unsealed.checkbox.map(|c| c.input_kind),
            Some(InputKind::Mouse)
        );
        assert_eq!(cb_unsealed.checkbox.map(|c| c.coalesced_count), Some(6));
        assert!(
            cb_unsealed
                .checkbox
                .is_some_and(|c| c.approach_decel_score > 700 && c.path_jitter_score > 0)
        );
        assert_eq!(
            cb_unsealed
                .checkbox
                .map(|c| (c.hit_x_permille, c.hit_y_permille)),
            Some((373, 480))
        );
        assert!(cb_unsealed.checkbox.is_some_and(|c| verify_checkbox_pow(
            nonce,
            &map,
            c.pow_nonce
        )));

        // Identical recorded pointer trajectory across a DIFFERENT challenge nonce and reaction_ms
        // MUST produce the exact same `trajectory_hash` so `TrajectoryReplayRing` catches macro replays:
        let second_nonce = 0x9999_8888_7777_6666_u64;
        replay_mouse_curve();
        sg_cb_hit(985, 65, 1792, 384, 4800, 800, mouse_flags);
        sg_collect_and_seal(map_le, lo_le, hi_le, second_nonce, mask_key);
        let second_unsealed = unseal_probe_telemetry(
            MOCK_ENV.with(|e| e.borrow().last_sealed),
            second_nonce,
            mask_key,
            &map,
            &prog,
        );
        assert_eq!(
            cb_unsealed.checkbox.map(|c| c.trajectory_hash),
            second_unsealed.checkbox.map(|c| c.trajectory_hash)
        );

        let expected_tag = execute_micro_vm(
            &map,
            &prog,
            VmInputs {
                nonce,
                probe_flags: cb_unsealed.probe_flags,
                worker_xor_digest: cb_unsealed.worker_xor_digest,
                webgl_renderer_hash: cb_unsealed.webgl_renderer_hash,
                webgl_float_packed: cb_unsealed.webgl_float_packed,
                layout_w1_milli_px: cb_unsealed.layout_w1_milli_px,
                layout_w2_milli_px: cb_unsealed.layout_w2_milli_px,
                checkbox: cb_unsealed.checkbox,
            },
        );
        assert_eq!(cb_unsealed.vm_tag, expected_tag);
    }

    #[test]
    fn wasm_catches_offscreencanvas_webgl_spoof_and_broken_4x4_shader() {
        MOCK_ENV.with(|e| {
            *e.borrow_mut() = MockBrowserEnv {
                // Main window claims Apple M3, while Worker OffscreenCanvas leaks SwiftShader:
                renderer: String::from("ANGLE (Apple, Apple M3, OpenGL 4.1)"),
                worker_reply: String::from(
                    "8|MacIntel|en-US,en|0|ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))",
                ),
                shader_4x4_works: false,
                ..MockBrowserEnv::default()
            };
        });

        let (map, prog, map_le, lo_le, hi_le) = pack_spec(0x7777_8888_9999_AAAA);
        sg_collect_and_seal(map_le, lo_le, hi_le, 0xCAFE, 0x1234);

        let sealed = MOCK_ENV.with(|e| e.borrow().last_sealed);
        let unsealed = unseal_probe_telemetry(sealed, 0xCAFE, 0x1234, &map, &prog);

        assert_ne!(unsealed.probe_flags & ProbeFlags::WORKER_MISMATCH, 0);
        assert_ne!(unsealed.probe_flags & ProbeFlags::SOFTWARE_WEBGL, 0);
        assert_ne!(unsealed.probe_flags & ProbeFlags::SHADER_FLOAT_MISMATCH, 0);
        assert_ne!(unsealed.worker_xor_digest, 0);
    }

    #[test]
    fn wasm_api_request_signer_seals_32b_sig_and_flags_webdriver() {
        MOCK_ENV.with(|e| *e.borrow_mut() = MockBrowserEnv::default());
        let (_, _, map_le, lo_le, hi_le) = pack_spec(0x1122_3344_5566_7788);
        let target_hash = compute_request_target_hash("GET", "/api/items", Some("page=1"));
        sg_sign_api_req(
            0xAABB_CCDD_EEFF_0011,
            0x2233_4455_6677_8899,
            map_le,
            lo_le,
            hi_le,
            (0x12_u32 << 16) | 9,
            1_765_100_000,
            0xCAFE_1234,
            1,
            target_hash,
        );
        let sig_bytes = MOCK_ENV.with(|e| e.borrow().last_sealed_bytes.clone());
        assert_eq!(sig_bytes.len(), API_SIG_RAW_LEN);
        let header = *sig_bytes.first_chunk::<16>().unwrap_or(&[0; 16]);
        let tag = *sig_bytes.last_chunk::<16>().unwrap_or(&[0; 16]);
        let schedule = ApiSigKeySchedule {
            key_k0: 0xAABB_CCDD_EEFF_0011,
            key_k1: 0x2233_4455_6677_8899,
            opcode_map_le: map_le,
            program_lo_le: lo_le,
            program_hi_le: hi_le,
        };
        assert_eq!(compute_api_sig_tag_128(schedule, &header, target_hash), tag);
        let claims = decrypt_verified_api_sig_header(schedule, header);
        assert_eq!(
            claims.map(|c| (c.webdriver_flagged, c.human_idle_secs, c.seq)),
            Some((false, 9, 1))
        );
    }

    #[test]
    fn wasm_probes_and_kinematics_cover_software_renderers_cdp_flexbox_worker_drop_and_modalities()
    {
        let (map, prog, map_le, lo_le, hi_le) = pack_spec(0x4444_5555_6666_7777);

        // 1. Software renderers (`llvmpipe`, `lavapipe`, `Software Rasterizer`, `Basic Render`, `Mesa OffScreen`),
        // tampered getter, `cdp_active`, broken Flexbox geometry, and empty worker reply (`WORKER_UNAVAILABLE`):
        for sw_renderer in [
            "llvmpipe (LLVM 17.0.6, 256 bits)",
            "Mesa lavapipe",
            "Google Software Rasterizer",
            "Microsoft Basic Render Driver",
            "Mesa OffScreen",
        ] {
            MOCK_ENV.with(|e| {
                *e.borrow_mut() = MockBrowserEnv {
                    webdriver_truthy: true,
                    webdriver_own_prop: true,
                    getter_source: String::from("() => false"),
                    hw_concurrency: 0.0,
                    worker_reply: String::new(),
                    renderer: String::from(sw_renderer),
                    cdp_active: true,
                    flex_w1: 5.0,
                    flex_w2: 5.0,
                    ..MockBrowserEnv::default()
                };
            });
            sg_collect_and_seal(map_le, lo_le, hi_le, 101, 202);
            let unsealed = unseal_probe_telemetry(
                MOCK_ENV.with(|e| e.borrow().last_sealed),
                101,
                202,
                &map,
                &prog,
            );
            assert_ne!(unsealed.probe_flags & ProbeFlags::WEBDRIVER, 0);
            assert_ne!(unsealed.probe_flags & ProbeFlags::SOFTWARE_WEBGL, 0);
            assert_ne!(unsealed.probe_flags & ProbeFlags::CDP_SIDE_CHANNEL, 0);
            assert_ne!(unsealed.probe_flags & ProbeFlags::LAYOUT_QUIRK_FAIL, 0);
            assert_ne!(unsealed.probe_flags & ProbeFlags::WORKER_UNAVAILABLE, 0);
        }

        // 2. Worker reporting `webdriver=1` in 4th pipe field + Touch, Keyboard, and out-of-bounds hit coordinates:
        MOCK_ENV.with(|e| {
            *e.borrow_mut() = MockBrowserEnv {
                worker_reply: String::from("8|MacIntel|en-US,en|1|llvmpipe"),
                ..MockBrowserEnv::default()
            };
        });
        let touch_flags = (2_u32 << 8) | u32::from(CheckboxIntegrityFlags::REQUIRED_BASE);
        sg_cb_reset();
        sg_cb_hit(250, 40, -16, 9_999, 4_800, 800, touch_flags);
        sg_collect_and_seal(map_le, lo_le, hi_le, 303, 404);
        let touch_unsealed = unseal_probe_telemetry(
            MOCK_ENV.with(|e| e.borrow().last_sealed),
            303,
            404,
            &map,
            &prog,
        );
        assert_eq!(
            touch_unsealed.checkbox.map(|c| c.input_kind),
            Some(InputKind::Touch)
        );
        assert_ne!(touch_unsealed.probe_flags & ProbeFlags::WEBDRIVER, 0);

        let key_flags = (3_u32 << 8) | u32::from(CheckboxIntegrityFlags::REQUIRED_BASE);
        sg_cb_reset();
        sg_cb_hit(310, 55, 0, 0, 0, 0, key_flags);
        sg_collect_and_seal(map_le, lo_le, hi_le, 505, 606);
        let key_unsealed = unseal_probe_telemetry(
            MOCK_ENV.with(|e| e.borrow().last_sealed),
            505,
            606,
            &map,
            &prog,
        );
        assert_eq!(
            key_unsealed.checkbox.map(|c| c.input_kind),
            Some(InputKind::Keyboard)
        );
    }
}
