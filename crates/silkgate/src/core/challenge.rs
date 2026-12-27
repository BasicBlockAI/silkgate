//! Single-use challenge nonce filter, unsealed WASM micro-VM verifier, and checkbox evaluator.

use std::collections::HashMap;
use std::sync::Mutex;

use rand::RngCore;
use silkgate_proto::GateLevel;
use silkgate_proto::vm::{
    OPCODE_COUNT, VM_PROGRAM_LEN, VmInputs, execute_micro_vm, unseal_probe_telemetry,
    verify_checkbox_pow,
};
use silkgate_proto::wire::{
    CheckboxIntegrityFlags, CheckboxTelemetry, ProbeFlags, SEALED_TELEMETRY_LEN,
    SealedProbeTelemetry,
};
use subtle::ConstantTimeEq;

pub use super::challenge_physics::{ChallengeForensicDetail, ChallengeRejectReason};
use super::challenge_physics::{
    diagnose_silent_escalation, is_flexbox_geometry_valid, is_modality_kinematics_valid,
};
pub use super::challenge_token::SubnetRateLimiter;
use super::challenge_token::{
    ChallengeSealInput, TrajectoryReplayRing, open_challenge_token, seal_challenge_token,
};
use super::cookie::{CanonicalSubnet, ProtocolProfileHash};
use super::secret::MasterSecret;

/// Strict lifetime of a Level 1 `Silent` inline `challenge_token` in milliseconds (`10 seconds`).
pub const CHALLENGE_TOKEN_TTL_MS: u64 = 10_000;

/// Interactive lifetime of a Level 2 `Checkbox` inline `challenge_token` in milliseconds (`2 minutes`).
pub const CHECKBOX_CHALLENGE_TTL_MS: u64 = 120_000;

/// Bounded capacity of the single-use challenge nonce replay table.
const MAX_NONCE_FILTER_ENTRIES: usize = 65_536;

/// Inline challenge specification embedded directly into the HTML challenge response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedChallenge {
    /// Encrypted stateless `Base64url` token sealing `(nonce, stream_mask_key, issued_at_ms, level, proto_hash)`.
    pub challenge_token: String,
    /// Server-issued 64-bit challenge nonce fed into the browser WASM micro-VM.
    pub nonce: u64,
    /// Required challenge tier (`Silent` or `Checkbox`).
    pub required_level: GateLevel,
    /// Per-challenge 64-bit key used to encrypt the `64-byte` WASM telemetry block.
    pub stream_mask_key: u64,
    /// Hourly permuted 8-byte micro-VM opcode table.
    pub opcode_map: [u8; OPCODE_COUNT],
    /// Hourly permuted 16-instruction micro-VM program.
    pub program: [u8; VM_PROGRAM_LEN],
}

/// Decoded payload from a verified `challenge_token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedChallengeToken {
    /// Single-use 64-bit challenge nonce.
    pub nonce: u64,
    /// Per-challenge 64-bit stream cipher key for unsealing the WASM telemetry block.
    pub stream_mask_key: u64,
    /// Server issuance timestamp in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Required gate tier (`Silent` or `Checkbox`).
    pub required_level: GateLevel,
    /// Hourly epoch used when deriving the VM program for this challenge.
    pub epoch_hour: u64,
}

/// Browser challenge verification submission sent via `POST /__silkgate/verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeSubmission {
    /// Echoed stateless inline `challenge_token`.
    pub challenge_token: String,
    /// Encrypted `64-byte` [`SealedProbeTelemetry`] block sealing both browser probes and checkbox physics.
    pub sealed_proof: [u8; SEALED_TELEMETRY_LEN],
}

/// Server-side context supplied during `POST /__silkgate/verify` evaluation.
#[derive(Debug, Clone, Copy)]
pub struct ChallengeVerifyContext {
    /// Current Unix time in milliseconds.
    pub now_ms: u64,
    /// Current connection's 3-tier adaptive protocol profile hash.
    pub proto_hash: ProtocolProfileHash,
    /// Client's canonical `/24` or `/48` subnet.
    pub client_subnet: CanonicalSubnet,
    /// Configured `/__silkgate/verify` rate limit per subnet per minute.
    pub verify_rpm_limit: u32,
    /// `true` when server-side TLS handshake contradicts the claimed modern browser `User-Agent`.
    pub tls_contradiction: bool,
}

/// Verdict returned by [`ChallengeEngine::verify_submission`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeOutcome {
    /// Verification succeeded; mint a 60-character pass cookie for this `session_id`.
    PassMintCookie {
        /// Newly generated 64-bit cryptographic `session_id`.
        session_id: u64,
        /// Tier solved (`Silent` or `Checkbox`).
        solved_level: GateLevel,
    },
    /// Ambiguous probe signal or TLS mismatch on a `Silent` check; smoothly upgrade to Level 2 Checkbox.
    EscalateToCheckbox(IssuedChallenge),
    /// Submission failed verification (expired, replayed, rate-limited, invalid VM proof, or bot physics).
    Rejected(ChallengeRejectReason),
}

#[derive(Debug)]
struct ChallengeReplayState {
    used_nonces: HashMap<u64, u64>,
    trajectory_ring: TrajectoryReplayRing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayCommitError {
    NonceReplayed,
    TrajectoryReplayed,
    CapacityExhausted,
}

/// Bounded single-use nonce filter, `/__silkgate/verify` subnet rate limiter, and trajectory anti-replay ring.
#[derive(Debug)]
pub struct ChallengeEngine {
    replay_state: Mutex<ChallengeReplayState>,
    verify_rate: SubnetRateLimiter,
}

impl Default for ChallengeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeEngine {
    /// Initializes a bounded challenge engine with zero background threads.
    #[must_use]
    pub fn new() -> Self {
        Self {
            replay_state: Mutex::new(ChallengeReplayState {
                used_nonces: HashMap::new(),
                trajectory_ring: TrajectoryReplayRing::new(),
            }),
            verify_rate: SubnetRateLimiter::new(),
        }
    }

    /// Issues a fresh stateless inline challenge for `required_level` (`Silent` or `Checkbox`).
    #[must_use]
    pub fn issue_challenge(
        &self,
        master: &MasterSecret,
        now_ms: u64,
        required_level: GateLevel,
        proto_hash: ProtocolProfileHash,
    ) -> IssuedChallenge {
        let mut rng = rand::rng();
        let nonce = rng.next_u64();
        let stream_mask_key = rng.next_u64() ^ 0x5347_4D41_534B_3236;
        let epoch_hour = (now_ms / 1_000) / 3_600;
        let (opcode_map, program) = master.with_hourly_epoch(epoch_hour, |hourly| {
            (hourly.vm_opcode_map, hourly.vm_program)
        });

        let effective_level = match required_level {
            GateLevel::Exempt | GateLevel::Silent => GateLevel::Silent,
            GateLevel::Checkbox => GateLevel::Checkbox,
        };

        let challenge_token = seal_challenge_token(
            master,
            ChallengeSealInput {
                epoch_hour,
                nonce,
                stream_mask_key,
                issued_at_ms: now_ms,
                level: effective_level,
                proto_hash,
            },
        );

        IssuedChallenge {
            challenge_token,
            nonce,
            required_level: effective_level,
            stream_mask_key,
            opcode_map,
            program,
        }
    }

    /// Unseals the `64-byte` WASM telemetry proof, verifies the hourly polymorphic micro-VM tag in constant time,
    /// and validates raw C++ layout, `WebGL`, `WebWorker`, and checkbox physics + asymmetric `PoW` server-side.
    pub fn verify_submission(
        &self,
        master: &MasterSecret,
        submission: &ChallengeSubmission,
        context: ChallengeVerifyContext,
    ) -> ChallengeOutcome {
        self.verify_submission_with_nonce(master, submission, context)
            .1
    }

    /// Identical to [`Self::verify_submission`], additionally returning the authenticated 64-bit
    /// `challenge_nonce` whenever `challenge_token` decrypts cleanly.
    pub fn verify_submission_with_nonce(
        &self,
        master: &MasterSecret,
        submission: &ChallengeSubmission,
        context: ChallengeVerifyContext,
    ) -> (Option<u64>, ChallengeOutcome) {
        let (nonce, outcome, _) =
            self.verify_submission_with_forensics(master, submission, context);
        (nonce, outcome)
    }

    /// Evaluates `submission` and returns `(authenticated_nonce, outcome, admin_forensic_detail)`
    /// with zero heap allocations and zero client-visible oracle differences.
    pub fn verify_submission_with_forensics(
        &self,
        master: &MasterSecret,
        submission: &ChallengeSubmission,
        context: ChallengeVerifyContext,
    ) -> (
        Option<u64>,
        ChallengeOutcome,
        Option<ChallengeForensicDetail>,
    ) {
        let now_sec = context.now_ms / 1_000;
        if context.verify_rpm_limit > 0
            && !self.verify_rate.check_and_increment(
                context.client_subnet,
                now_sec,
                context.verify_rpm_limit,
            )
        {
            return (
                None,
                ChallengeOutcome::Rejected(ChallengeRejectReason::RateLimited),
                Some(ChallengeForensicDetail::VerifyRateLimited),
            );
        }

        let Some(verified_token) = open_challenge_token(
            master,
            &submission.challenge_token,
            context.now_ms,
            context.proto_hash,
        ) else {
            return (
                None,
                ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidToken),
                Some(ChallengeForensicDetail::TokenInvalidOrTlsMismatch),
            );
        };
        let nonce = Some(verified_token.nonce);

        let token_ttl_ms = match verified_token.required_level {
            GateLevel::Checkbox => CHECKBOX_CHALLENGE_TTL_MS,
            GateLevel::Exempt | GateLevel::Silent => CHALLENGE_TOKEN_TTL_MS,
        };
        if context.now_ms < verified_token.issued_at_ms
            || context.now_ms.saturating_sub(verified_token.issued_at_ms) > token_ttl_ms
        {
            return (
                nonce,
                ChallengeOutcome::Rejected(ChallengeRejectReason::ExpiredToken),
                Some(ChallengeForensicDetail::TokenExpired),
            );
        }

        let accept_deadline_ms = verified_token.issued_at_ms.saturating_add(token_ttl_ms);
        if self.is_nonce_already_consumed(verified_token.nonce, context.now_ms) {
            return (
                nonce,
                ChallengeOutcome::Rejected(ChallengeRejectReason::NonceReplayed),
                Some(ChallengeForensicDetail::NonceReplayed),
            );
        }

        let (opcode_map, program) = master.with_hourly_epoch(verified_token.epoch_hour, |hourly| {
            (hourly.vm_opcode_map, hourly.vm_program)
        });
        let unsealed = unseal_probe_telemetry(
            submission.sealed_proof,
            verified_token.nonce,
            verified_token.stream_mask_key,
            &opcode_map,
            &program,
        );

        let expected_tag = execute_micro_vm(
            &opcode_map,
            &program,
            VmInputs {
                nonce: verified_token.nonce,
                probe_flags: unsealed.probe_flags,
                worker_xor_digest: unsealed.worker_xor_digest,
                webgl_renderer_hash: unsealed.webgl_renderer_hash,
                webgl_float_packed: unsealed.webgl_float_packed,
                layout_w1_milli_px: unsealed.layout_w1_milli_px,
                layout_w2_milli_px: unsealed.layout_w2_milli_px,
                checkbox: unsealed.checkbox,
            },
        );

        if expected_tag
            .to_le_bytes()
            .ct_eq(&unsealed.vm_tag.to_le_bytes())
            .unwrap_u8()
            == 0
        {
            return (
                nonce,
                ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidVmProof),
                Some(ChallengeForensicDetail::VmProofInvalid),
            );
        }

        let (outcome, detail) = self.evaluate_and_commit_tier(
            master,
            verified_token,
            accept_deadline_ms,
            context,
            opcode_map,
            &unsealed,
        );
        (nonce, outcome, detail)
    }

    fn evaluate_and_commit_tier(
        &self,
        master: &MasterSecret,
        verified_token: VerifiedChallengeToken,
        accept_deadline_ms: u64,
        context: ChallengeVerifyContext,
        opcode_map: [u8; OPCODE_COUNT],
        unsealed: &SealedProbeTelemetry,
    ) -> (ChallengeOutcome, Option<ChallengeForensicDetail>) {
        match verified_token.required_level {
            GateLevel::Exempt | GateLevel::Silent => {
                if let Err(commit_err) = self.commit_verified_replay_state(
                    verified_token.nonce,
                    accept_deadline_ms,
                    context.now_ms,
                    None,
                ) {
                    return map_replay_commit_error(commit_err);
                }
                if let Some(escalation_reason) =
                    diagnose_silent_escalation(unsealed, context.tls_contradiction)
                {
                    (
                        ChallengeOutcome::EscalateToCheckbox(self.issue_challenge(
                            master,
                            context.now_ms,
                            GateLevel::Checkbox,
                            context.proto_hash,
                        )),
                        Some(escalation_reason),
                    )
                } else {
                    (
                        ChallengeOutcome::PassMintCookie {
                            session_id: rand::rng().next_u64(),
                            solved_level: GateLevel::Silent,
                        },
                        None,
                    )
                }
            }
            GateLevel::Checkbox => {
                let Some(telemetry) = unsealed.checkbox else {
                    return (
                        ChallengeOutcome::Rejected(ChallengeRejectReason::MissingCheckboxTelemetry),
                        Some(ChallengeForensicDetail::CheckboxTelemetryMissing),
                    );
                };
                if !verify_checkbox_pow(verified_token.nonce, &opcode_map, telemetry.pow_nonce) {
                    return (
                        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPow),
                        Some(ChallengeForensicDetail::CheckboxPowInvalid),
                    );
                }
                if let Err(physics_detail) =
                    validate_checkbox_physics_stateless(unsealed, telemetry)
                {
                    return (
                        ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics),
                        Some(physics_detail),
                    );
                }
                if let Err(commit_err) = self.commit_verified_replay_state(
                    verified_token.nonce,
                    accept_deadline_ms,
                    context.now_ms,
                    Some(telemetry.trajectory_hash),
                ) {
                    return map_replay_commit_error(commit_err);
                }
                (
                    ChallengeOutcome::PassMintCookie {
                        session_id: rand::rng().next_u64(),
                        solved_level: GateLevel::Checkbox,
                    },
                    None,
                )
            }
        }
    }

    fn is_nonce_already_consumed(&self, nonce: u64, now_ms: u64) -> bool {
        let guard = self
            .replay_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .used_nonces
            .get(&nonce)
            .is_some_and(|&deadline_ms| now_ms <= deadline_ms)
    }

    fn commit_verified_replay_state(
        &self,
        nonce: u64,
        accept_deadline_ms: u64,
        now_ms: u64,
        trajectory_hash: Option<u64>,
    ) -> Result<(), ReplayCommitError> {
        let mut guard = self
            .replay_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .used_nonces
            .get(&nonce)
            .is_some_and(|&deadline_ms| now_ms <= deadline_ms)
        {
            return Err(ReplayCommitError::NonceReplayed);
        }
        if let Some(hash) = trajectory_hash
            && guard.trajectory_ring.contains(hash)
        {
            return Err(ReplayCommitError::TrajectoryReplayed);
        }
        if guard.used_nonces.len() >= MAX_NONCE_FILTER_ENTRIES
            && !guard.used_nonces.contains_key(&nonce)
        {
            guard
                .used_nonces
                .retain(|_, &mut deadline_ms| now_ms <= deadline_ms);
            if guard.used_nonces.len() >= MAX_NONCE_FILTER_ENTRIES {
                return Err(ReplayCommitError::CapacityExhausted);
            }
        }
        guard.used_nonces.insert(nonce, accept_deadline_ms);
        if let Some(hash) = trajectory_hash {
            guard.trajectory_ring.insert_unchecked(hash);
        }
        Ok(())
    }
}

const fn map_replay_commit_error(
    error: ReplayCommitError,
) -> (ChallengeOutcome, Option<ChallengeForensicDetail>) {
    match error {
        ReplayCommitError::NonceReplayed => (
            ChallengeOutcome::Rejected(ChallengeRejectReason::NonceReplayed),
            Some(ChallengeForensicDetail::NonceReplayed),
        ),
        ReplayCommitError::TrajectoryReplayed => (
            ChallengeOutcome::Rejected(ChallengeRejectReason::InvalidCheckboxPhysics),
            Some(ChallengeForensicDetail::TrajectoryReplayed),
        ),
        ReplayCommitError::CapacityExhausted => (
            ChallengeOutcome::Rejected(ChallengeRejectReason::RateLimited),
            Some(ChallengeForensicDetail::VerifyRateLimited),
        ),
    }
}

fn validate_checkbox_physics_stateless(
    probe: &SealedProbeTelemetry,
    telemetry: CheckboxTelemetry,
) -> Result<(), ChallengeForensicDetail> {
    let flags = ProbeFlags::from_bits_truncate(probe.probe_flags);
    if (flags.bits() & ProbeFlags::WEBDRIVER) != 0 {
        return Err(ChallengeForensicDetail::AutomationWebdriver);
    }
    if (flags.bits() & ProbeFlags::WORKER_MISMATCH) != 0
        || (probe.worker_xor_digest != 0 && (flags.bits() & ProbeFlags::WORKER_UNAVAILABLE) == 0)
    {
        return Err(ChallengeForensicDetail::WorkerEnvMismatch);
    }
    if (flags.bits() & ProbeFlags::LAYOUT_QUIRK_FAIL) != 0 || !is_flexbox_geometry_valid(probe) {
        return Err(ChallengeForensicDetail::LayoutGeometryAnomaly);
    }
    if (telemetry.integrity_flags & CheckboxIntegrityFlags::REQUIRED_BASE)
        != CheckboxIntegrityFlags::REQUIRED_BASE
    {
        return Err(ChallengeForensicDetail::UntrustedSyntheticEvent);
    }
    if !(80..=120_000).contains(&telemetry.reaction_ms) || telemetry.hold_ms > 8_000 {
        return Err(ChallengeForensicDetail::TimingBoundsAnomaly);
    }
    if telemetry.trajectory_hash == 0 || !is_modality_kinematics_valid(telemetry) {
        return Err(ChallengeForensicDetail::KinematicsDeadCenterOrLinear);
    }
    Ok(())
}
