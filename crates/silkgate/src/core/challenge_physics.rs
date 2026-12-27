//! Server-side browser probe forensic codes, Flexbox geometry checks, and Level 2 Checkbox kinematics rules.

use silkgate_proto::wire::{
    CheckboxIntegrityFlags, CheckboxTelemetry, InputKind, ProbeFlags, SealedProbeTelemetry,
};

/// Admin-only internal probe escalation or verification failure forensic code.
///
/// Recorded exclusively inside server memory (`InterceptRecord.verify_detail`) for authenticated
/// operators; never serialized to client challenge responses (`Zero Client Oracle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeForensicDetail {
    /// Subnet exceeded `security.verify_rate_limit_per_min`.
    VerifyRateLimited,
    /// `POST /__silkgate/verify` payload or `128`-hex proof was malformed.
    MalformedSubmission,
    /// `challenge_token` failed AEAD decryption or TLS protocol profile changed across requests.
    TokenInvalidOrTlsMismatch,
    /// `challenge_token` exceeded its validity window (`10s` Silent / `120s` Checkbox).
    TokenExpired,
    /// Single-use `challenge_nonce` was already consumed by an earlier submission.
    NonceReplayed,
    /// Hourly polymorphic micro-VM sponge tag failed constant-time verification.
    VmProofInvalid,
    /// Server-side TLS handshake traits contradicted the claimed modern browser `User-Agent`.
    TlsUaContradiction,
    /// `navigator.webdriver` or `Navigator.prototype` getter tampering detected.
    AutomationWebdriver,
    /// Main `Window` vs. dedicated `Blob WebWorker` hardware or `OffscreenCanvas` `WebGL` mismatch.
    WorkerEnvMismatch,
    /// Dedicated `Blob WebWorker` failed to respond or was blocked by environment emulation.
    WorkerUnavailable,
    /// Software `WebGL` rasterizer (`SwiftShader`, `llvmpipe`, `Software Rasterizer`) or missing context.
    SoftwareWebglGpu,
    /// `4x4` `WebGL` fragment shader float pipeline or `HIGH_FLOAT` precision mismatch.
    WebglShaderMismatch,
    /// Active Chrome `DevTools` Protocol (`CDP`) runtime serialization side-channel triggered.
    CdpDevtoolsAttached,
    /// Native C++ `ShadowRoot + Flexbox` `37.5px` (`1:2`) sub-pixel layout geometry failed.
    LayoutGeometryAnomaly,
    /// Interactive Level 2 challenge submitted without `CheckboxTelemetry`.
    CheckboxTelemetryMissing,
    /// Background 17-bit asymmetric preimage lock (`pow_nonce`) failed verification.
    CheckboxPowInvalid,
    /// Untrusted synthetic DOM event (`isTrusted` or paired press-before-release missing).
    UntrustedSyntheticEvent,
    /// Reaction time (`< 80 ms` or `> 120 s`) or press dwell (`> 8 s`) outside human bounds.
    TimingBoundsAnomaly,
    /// Dead-center `(500‰, 500‰)` zero-approach snap or zero-jitter collinear linear interpolation.
    KinematicsDeadCenterOrLinear,
    /// Exact 64-bit pointer/touch gesture trajectory hash replayed across submissions.
    TrajectoryReplayed,
}

impl ChallengeForensicDetail {
    /// Stable `snake_case` identifier serialized into `InterceptRecord.verify_detail`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyRateLimited => "verify_rate_limited",
            Self::MalformedSubmission => "malformed_submission",
            Self::TokenInvalidOrTlsMismatch => "token_invalid_or_tls_mismatch",
            Self::TokenExpired => "token_expired",
            Self::NonceReplayed => "nonce_replayed",
            Self::VmProofInvalid => "vm_proof_invalid",
            Self::TlsUaContradiction => "tls_ua_contradiction",
            Self::AutomationWebdriver => "automation_webdriver",
            Self::WorkerEnvMismatch => "worker_env_mismatch",
            Self::WorkerUnavailable => "worker_unavailable",
            Self::SoftwareWebglGpu => "software_webgl_gpu",
            Self::WebglShaderMismatch => "webgl_shader_mismatch",
            Self::CdpDevtoolsAttached => "cdp_devtools_attached",
            Self::LayoutGeometryAnomaly => "layout_geometry_anomaly",
            Self::CheckboxTelemetryMissing => "checkbox_telemetry_missing",
            Self::CheckboxPowInvalid => "checkbox_pow_invalid",
            Self::UntrustedSyntheticEvent => "untrusted_synthetic_event",
            Self::TimingBoundsAnomaly => "timing_bounds_anomaly",
            Self::KinematicsDeadCenterOrLinear => "kinematics_dead_center_or_linear",
            Self::TrajectoryReplayed => "trajectory_replayed",
        }
    }
}

/// Diagnostic reason a challenge submission was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeRejectReason {
    /// Subnet exceeded `verify_rate_limit_per_min`.
    RateLimited,
    /// `challenge_token` was malformed, tampered, or bound to a different TLS profile.
    InvalidToken,
    /// `challenge_token` exceeded its validity window (`10s` Silent / `120s` Checkbox).
    ExpiredToken,
    /// `nonce` was already consumed by an earlier `POST /__silkgate/verify` request.
    NonceReplayed,
    /// Unsealed micro-VM sponge tag did not match the server's hourly polymorphic execution.
    InvalidVmProof,
    /// Level 2 Checkbox telemetry was missing on an interactive challenge.
    MissingCheckboxTelemetry,
    /// Level 2 Checkbox 17-bit asymmetric preimage puzzle (`pow_nonce`) failed verification.
    InvalidCheckboxPow,
    /// Physical pointer/keyboard checkbox invariants, event trust, or automation flags failed.
    InvalidCheckboxPhysics,
}

pub(super) fn is_modality_kinematics_valid(telemetry: CheckboxTelemetry) -> bool {
    let inside_box = telemetry.hit_x_permille <= 1_000 && telemetry.hit_y_permille <= 1_000;
    let is_dead_center = (495..=505).contains(&telemetry.hit_x_permille)
        && (495..=505).contains(&telemetry.hit_y_permille);

    match telemetry.input_kind {
        InputKind::Mouse => {
            if !inside_box {
                return false;
            }
            if telemetry.coalesced_count == 0 {
                return telemetry.reaction_ms >= 160 && telemetry.hold_ms >= 15 && !is_dead_center;
            }
            !(telemetry.coalesced_count >= 4
                && telemetry.approach_decel_score == 0
                && telemetry.path_jitter_score == 0
                && is_dead_center)
        }
        InputKind::Touch => {
            inside_box && telemetry.hold_ms >= 4 && !(telemetry.hold_ms < 12 && is_dead_center)
        }
        InputKind::Keyboard => {
            if (telemetry.integrity_flags & CheckboxIntegrityFlags::ASSISTIVE_TECH_CLICK) != 0 {
                telemetry.reaction_ms >= 150
            } else {
                telemetry.hold_ms >= 6
            }
        }
    }
}

/// Independently verifies raw C++ Flexbox `37.5px` (`1:2`) geometry, `WebWorker` parity, and `4x4` `WebGL` shader precision,
/// returning `None` when clean or the exact [`ChallengeForensicDetail`] triggering `Silent -> Checkbox` escalation.
pub(super) fn diagnose_silent_escalation(
    probe: &SealedProbeTelemetry,
    tls_contradiction: bool,
) -> Option<ChallengeForensicDetail> {
    let flags = ProbeFlags::from_bits_truncate(probe.probe_flags);
    if (flags.bits() & ProbeFlags::WEBDRIVER) != 0 {
        return Some(ChallengeForensicDetail::AutomationWebdriver);
    }
    if (flags.bits() & ProbeFlags::WORKER_MISMATCH) != 0 || probe.worker_xor_digest != 0 {
        return Some(ChallengeForensicDetail::WorkerEnvMismatch);
    }
    if (flags.bits() & ProbeFlags::CDP_SIDE_CHANNEL) != 0 {
        return Some(ChallengeForensicDetail::CdpDevtoolsAttached);
    }
    if (flags.bits() & ProbeFlags::SOFTWARE_WEBGL) != 0 {
        return Some(ChallengeForensicDetail::SoftwareWebglGpu);
    }
    if (flags.bits() & ProbeFlags::SHADER_FLOAT_MISMATCH) != 0 {
        return Some(ChallengeForensicDetail::WebglShaderMismatch);
    }
    if (flags.bits() & ProbeFlags::LAYOUT_QUIRK_FAIL) != 0 || !is_flexbox_geometry_valid(probe) {
        return Some(ChallengeForensicDetail::LayoutGeometryAnomaly);
    }
    if (flags.bits() & ProbeFlags::WORKER_UNAVAILABLE) != 0 {
        return Some(ChallengeForensicDetail::WorkerUnavailable);
    }
    if probe.probe_flags != 0 {
        return Some(ChallengeForensicDetail::AutomationWebdriver);
    }
    if tls_contradiction {
        return Some(ChallengeForensicDetail::TlsUaContradiction);
    }
    let has_gl_ctx = ((probe.webgl_float_packed >> 24) & 1) == 1;
    if !has_gl_ctx || probe.webgl_renderer_hash == 0 {
        return Some(ChallengeForensicDetail::SoftwareWebglGpu);
    }
    let shader_4x4_ok = ((probe.webgl_float_packed >> 25) & 1) == 1;
    let gl_precision = probe.webgl_float_packed & 0xFF;
    if !shader_4x4_ok || gl_precision < 10 {
        return Some(ChallengeForensicDetail::WebglShaderMismatch);
    }
    None
}

pub(super) fn is_flexbox_geometry_valid(probe: &SealedProbeTelemetry) -> bool {
    let sum = probe
        .layout_w1_milli_px
        .saturating_add(probe.layout_w2_milli_px);
    (11_300..=13_700).contains(&probe.layout_w1_milli_px)
        && (22_600..=27_400).contains(&probe.layout_w2_milli_px)
        && (36_000..=39_000).contains(&sum)
}
