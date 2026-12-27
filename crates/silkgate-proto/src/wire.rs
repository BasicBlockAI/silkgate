//! `#![no_std]` fixed-size wire constants and `64-byte` WASM-sealed probe + checkbox telemetry block.

/// Raw binary length of the `SilkGate` pass cookie (`1B epoch + 16B salt + 12B payload + 16B tag`).
pub const PASS_COOKIE_RAW_LEN: usize = 45;

/// Unpadded `Base64url` character length of a 45-byte pass cookie.
pub const PASS_COOKIE_B64_LEN: usize = 60;

/// Exact binary length of the WASM-sealed raw probe + checkbox telemetry proof (`64 bytes` -> `128` hex chars).
pub const SEALED_TELEMETRY_LEN: usize = 64;

/// Internal headless/automation anomaly bitflags computed exclusively inside WASM and server memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeFlags(u32);

impl ProbeFlags {
    /// `navigator.webdriver` truthy, instance-shadowed, or tampered `Navigator.prototype` getter.
    pub const WEBDRIVER: u32 = 1 << 0;
    /// Main `Window` vs. dedicated `Blob WebWorker` (`navigator` + `OffscreenCanvas` `WebGL`) mismatch.
    pub const WORKER_MISMATCH: u32 = 1 << 1;
    /// Software `WebGL` rasterizer (`SwiftShader`, `llvmpipe`, `lavapipe`, `Software Rasterizer`) or missing context.
    pub const SOFTWARE_WEBGL: u32 = 1 << 2;
    /// `4x4` `WebGL` fragment shader float `readPixels` pipeline or `HIGH_FLOAT` precision failed/mismatched.
    pub const SHADER_FLOAT_MISMATCH: u32 = 1 << 3;
    /// Active Chrome `DevTools` Protocol (`CDP`) runtime serialization getter side-channel triggered.
    pub const CDP_SIDE_CHANNEL: u32 = 1 << 4;
    /// Native C++ `ShadowRoot + Flexbox` `37.5px` (`1:2`) sub-pixel layout geometry failed.
    pub const LAYOUT_QUIRK_FAIL: u32 = 1 << 5;
    /// `Blob WebWorker` failed to respond or was blocked by environment emulation.
    pub const WORKER_UNAVAILABLE: u32 = 1 << 6;

    /// Wraps a raw 32-bit probe bitmask, masking off undefined upper bits.
    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & 0x007F)
    }

    /// Returns the raw 32-bit bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when zero headless or automation anomalies were observed.
    #[must_use]
    pub const fn is_clean(self) -> bool {
        self.0 == 0
    }
}

/// Physical input device type used to complete a Level 2 Checkbox confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InputKind {
    /// Desktop mouse or trackpad pointer (`pointerType === "mouse"`).
    Mouse = 1,
    /// Touchscreen tap (`pointerType === "touch"` or `"pen"`).
    Touch = 2,
    /// WCAG keyboard activation (`Tab` focus + `Space` / `Enter` key).
    Keyboard = 3,
}

impl InputKind {
    /// Converts a wire byte into a typed [`InputKind`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Mouse),
            2 => Some(Self::Touch),
            3 => Some(Self::Keyboard),
            _ => None,
        }
    }
}

/// Closed-Shadow-DOM event provenance and press-release lifecycle bitflags sealed inside [`CheckboxTelemetry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CheckboxIntegrityFlags(u16);

impl CheckboxIntegrityFlags {
    /// Button rendered with non-zero CSS geometry and observed a paired press-before-release sequence.
    pub const PAIRED_PRESS_RELEASE: u16 = 1 << 0;
    /// `event.isTrusted === true` with zero instance own-property shadowing and native `Event.prototype.isTrusted` getter.
    pub const NATIVE_EVENT_TRUST: u16 = 1 << 1;
    /// Screen-reader / switch-control virtual activation (`MouseEvent.detail === 0` without physical pointer/key down).
    pub const ASSISTIVE_TECH_CLICK: u16 = 1 << 2;
    /// Mandatory baseline integrity bitmask required on every legitimate Level 2 Checkbox completion.
    pub const REQUIRED_BASE: u16 = Self::PAIRED_PRESS_RELEASE | Self::NATIVE_EVENT_TRUST;

    /// Masks a raw 16-bit wire word down to defined integrity flags.
    #[must_use]
    pub const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits & 0x0007)
    }

    /// Returns the raw 16-bit bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }
}

/// Physical interaction telemetry and asymmetric preimage nonce captured inside the closed Shadow Root and sealed in WASM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckboxTelemetry {
    /// Elapsed milliseconds between checkbox render and activation.
    pub reaction_ms: u32,
    /// Press-to-release dwell duration (`pointerdown -> pointerup` or `keydown -> keyup`) in ms.
    pub hold_ms: u32,
    /// Button-relative horizontal hit position in permille (`0..=1000` inside box; `> 1000` out-of-bounds synthetic).
    pub hit_x_permille: u16,
    /// Button-relative vertical hit position in permille (`0..=1000` inside box; `> 1000` out-of-bounds synthetic).
    pub hit_y_permille: u16,
    /// Number of hardware-coalesced pointer samples observed during approach.
    pub coalesced_count: u16,
    /// Approach deceleration ratio (`0..=1000`; `> 0` indicates Fitts's-law terminal slowdown).
    pub approach_decel_score: u16,
    /// Non-collinear angular curvature & speed-variance score (`0..=1000`; `0` on linear step bots).
    pub path_jitter_score: u16,
    /// [`CheckboxIntegrityFlags`] bitmask verifying native `Event.prototype.isTrusted` and paired press-release.
    pub integrity_flags: u16,
    /// 32-bit preimage nonce solving the Level 2 Checkbox asymmetric hash puzzle bound to `(nonce, opcode_map)`.
    pub pow_nonce: u32,
    /// Input modality used to check the box.
    pub input_kind: InputKind,
    /// 64-bit geometric hash of the approach/press micro-trajectory for anti-replay detection.
    pub trajectory_hash: u64,
}

/// Raw browser probe + optional Level 2 Checkbox measurements collected and encrypted inside WASM (`64 bytes`).
///
/// Never transmitted as plaintext JSON fields so clients observe zero oracle feedback and cannot forge
/// outer `checkbox` JSON outside WASM's polymorphic micro-VM sponge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedProbeTelemetry {
    /// Internal [`ProbeFlags`] bitmask assembled inside WASM without branching.
    pub probe_flags: u32,
    /// `main_thread_hash ^ worker_thread_hash` (`0` iff both threads report identical `navigator` + `WebGL`).
    pub worker_xor_digest: u32,
    /// Combined `FNV-1a` digest of unmasked `WebGL` renderer string and `4x4` shader `readPixels` float residuals.
    pub webgl_renderer_hash: u32,
    /// Packed `WebGL` descriptor (`(shader4x4_ok << 25) | (ctx_ok << 24) | (range_min << 16) | (range_max << 8) | precision`).
    pub webgl_float_packed: u32,
    /// Measured C++ Flexbox `flex: 1` child width in milli-pixels (`round(w1 * 1000.0)`, expected `~12_500`).
    pub layout_w1_milli_px: u32,
    /// Measured C++ Flexbox `flex: 2` child width in milli-pixels (`round(w2 * 1000.0)`, expected `~25_000`).
    pub layout_w2_milli_px: u32,
    /// Optional Level 2 Checkbox physical telemetry sealed directly inside WASM.
    pub checkbox: Option<CheckboxTelemetry>,
    /// 64-bit hourly polymorphic micro-VM sponge tag authenticating all preceding `56 bytes` + server `nonce`.
    pub vm_tag: u64,
}

impl SealedProbeTelemetry {
    /// Packs the 6 probe words + 32-byte checkbox frame (`56 bytes` total) prior to `vm_tag` computation.
    #[must_use]
    pub fn pack_authenticated_body(
        probe_flags: u32,
        worker_xor_digest: u32,
        webgl_renderer_hash: u32,
        webgl_float_packed: u32,
        layout_w1_milli_px: u32,
        layout_w2_milli_px: u32,
        checkbox: Option<CheckboxTelemetry>,
    ) -> [u8; 56] {
        let (
            reaction_ms,
            hold_and_kind,
            hit_geometry_packed,
            motion_packed,
            pow_nonce,
            jitter_and_flags,
            trajectory_hash,
        ) = match checkbox {
            Some(sample) => {
                let kind_byte = u32::from(sample.input_kind as u8);
                let hold_and_kind = (kind_byte << 24) | sample.hold_ms.min(0x00FF_FFFF);
                let hit_geometry_packed =
                    (u32::from(sample.hit_x_permille) << 16) | u32::from(sample.hit_y_permille);
                let motion_packed = (u32::from(sample.coalesced_count) << 16)
                    | u32::from(sample.approach_decel_score);
                let clean_flags =
                    CheckboxIntegrityFlags::from_bits_truncate(sample.integrity_flags).bits();
                let jitter_and_flags =
                    (u32::from(sample.path_jitter_score) << 16) | u32::from(clean_flags);
                (
                    sample.reaction_ms,
                    hold_and_kind,
                    hit_geometry_packed,
                    motion_packed,
                    sample.pow_nonce,
                    jitter_and_flags,
                    sample.trajectory_hash,
                )
            }
            None => (0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u64),
        };

        let mut out = [0_u8; 56];
        let words_u32 = [
            probe_flags,
            worker_xor_digest,
            webgl_renderer_hash,
            webgl_float_packed,
            layout_w1_milli_px,
            layout_w2_milli_px,
            reaction_ms,
            hold_and_kind,
            hit_geometry_packed,
            motion_packed,
            pow_nonce,
            jitter_and_flags,
        ];
        if let Some((words_48, tail)) = out.split_first_chunk_mut::<48>() {
            for (slot, word) in words_48.as_chunks_mut::<4>().0.iter_mut().zip(words_u32) {
                *slot = word.to_le_bytes();
            }
            if let Some(trajectory_slot) = tail.first_chunk_mut::<8>() {
                *trajectory_slot = trajectory_hash.to_le_bytes();
            }
        }
        out
    }

    /// Serializes the full `64-byte` record (`56B body + 8B vm_tag`).
    #[must_use]
    pub fn to_bytes(self) -> [u8; SEALED_TELEMETRY_LEN] {
        let body = Self::pack_authenticated_body(
            self.probe_flags,
            self.worker_xor_digest,
            self.webgl_renderer_hash,
            self.webgl_float_packed,
            self.layout_w1_milli_px,
            self.layout_w2_milli_px,
            self.checkbox,
        );
        let mut out = [0_u8; SEALED_TELEMETRY_LEN];
        if let Some((body_dest, tail)) = out.split_first_chunk_mut::<56>() {
            *body_dest = body;
            if let Some(tag_dest) = tail.first_chunk_mut::<8>() {
                *tag_dest = self.vm_tag.to_le_bytes();
            }
        }
        out
    }

    /// Deserializes a `64-byte` little-endian block back into [`SealedProbeTelemetry`].
    #[must_use]
    pub fn from_bytes(raw: [u8; SEALED_TELEMETRY_LEN]) -> Self {
        let read_u32 = |offset: usize| -> u32 {
            raw.get(offset..)
                .and_then(|tail| tail.first_chunk::<4>())
                .copied()
                .map_or(0, u32::from_le_bytes)
        };
        let read_u64 = |offset: usize| -> u64 {
            raw.get(offset..)
                .and_then(|tail| tail.first_chunk::<8>())
                .copied()
                .map_or(0, u64::from_le_bytes)
        };

        let probe_flags = read_u32(0);
        let worker_xor_digest = read_u32(4);
        let webgl_renderer_hash = read_u32(8);
        let webgl_float_packed = read_u32(12);
        let layout_w1_milli_px = read_u32(16);
        let layout_w2_milli_px = read_u32(20);

        let reaction_ms = read_u32(24);
        let hold_and_kind = read_u32(28);
        let hit_geometry_packed = read_u32(32);
        let motion_packed = read_u32(36);
        let pow_nonce = read_u32(40);
        let jitter_and_flags = read_u32(44);
        let trajectory_hash = read_u64(48);
        let vm_tag = read_u64(56);

        let kind_u8 = u8::try_from(hold_and_kind >> 24).unwrap_or(0);
        let checkbox = InputKind::from_u8(kind_u8).map(|input_kind| {
            let horizontal_permille = u16::try_from(hit_geometry_packed >> 16).unwrap_or(0);
            let vertical_permille = u16::try_from(hit_geometry_packed & 0xFFFF).unwrap_or(0);
            let coalesced_count = u16::try_from(motion_packed >> 16).unwrap_or(0);
            let approach_decel_score = u16::try_from(motion_packed & 0xFFFF).unwrap_or(0);
            let path_jitter_score = u16::try_from(jitter_and_flags >> 16).unwrap_or(0);
            let raw_flags = u16::try_from(jitter_and_flags & 0xFFFF).unwrap_or(0);
            CheckboxTelemetry {
                reaction_ms,
                hold_ms: hold_and_kind & 0x00FF_FFFF,
                hit_x_permille: horizontal_permille,
                hit_y_permille: vertical_permille,
                coalesced_count,
                approach_decel_score,
                path_jitter_score,
                integrity_flags: CheckboxIntegrityFlags::from_bits_truncate(raw_flags).bits(),
                pow_nonce,
                input_kind,
                trajectory_hash,
            }
        });

        Self {
            probe_flags,
            worker_xor_digest,
            webgl_renderer_hash,
            webgl_float_packed,
            layout_w1_milli_px,
            layout_w2_milli_px,
            checkbox,
            vm_tag,
        }
    }
}
