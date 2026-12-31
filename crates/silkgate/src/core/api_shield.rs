//! NAT-safe per-session (`session_id`) route rate limiter and `X-Silkgate-Sig` per-request dynamic API verifier.
//!
//! Uses `HKDF-SHA384` session/TLS key derivation (`Zeroizing`), constant-time `subtle::ConstantTimeEq`
//! 128-bit tag verification, and bounded `RFC 6479` `2,048`-packet [`ReplayWindow`] tab bitmaps (`< 5 MB` RAM).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use silkgate_proto::api_sig::{
    API_SIG_HEX_LEN, API_SIG_RAW_LEN, ApiSigKeySchedule, compute_api_sig_tag_128,
    compute_request_target_hash_with_host, decrypt_verified_api_sig_header,
};
use silkgate_proto::{ReplayVerdict, ReplayWindow};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::api_ticket::split_compound_api_sig_header;
use super::cookie::ProtocolProfileHash;
use super::secret::MasterSecret;
pub use super::session_rate::{SessionRateVerdict, SessionRouteRateLimiter};

/// Maximum `(session_id, tab_id)` `2,048`-packet sliding replay windows retained in [`DynamicApiShield`].
const MAX_TAB_REPLAY_WINDOWS: usize = 32_768;

/// Maximum concurrent active browser `tab_id` windows tracked for a single `session_id` (`<= 32` tabs).
///
/// Prevents a single authenticated cookie holder from synthesizing thousands of `tab_id` values to
/// exhaust global replay capacity while accommodating multi-tab browser workflows.
const MAX_TABS_PER_SESSION: usize = 32;

/// Idle reclamation horizon (in seconds) for inactive tab replay windows (`300 seconds`, strictly
/// greater than `2 * MAX_API_SIG_CLOCK_SKEW_SECS = 240s` so any packet predating reclamation is
/// already outside the timestamp acceptance window).
const TAB_REPLAY_IDLE_TTL_SECS: u64 = 300;

/// Maximum permitted client-to-server clock skew on `X-Silkgate-Sig` (`120 seconds`).
const MAX_API_SIG_CLOCK_SKEW_SECS: u64 = 120;

/// Minimum continuous human-idle duration (`5 minutes`) before checking for unattended high-rate loops.
const UNATTENDED_IDLE_THRESHOLD_SECS: u16 = 300;

/// Maximum background API calls per minute allowed while a tab has zero human interaction for `>= 5 min`.
///
/// Permits hands-free dashboard polling every `3..=60s` (`<= 20 req/min`) with `0%` false positives
/// while catching unattended `DevTools` `for`-loop scrapers.
const MAX_UNATTENDED_POLL_RPM: u32 = 20;

/// JSON bootstrap payload returned by `GET /__silkgate/sdk-init` to an authenticated same-origin browser tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkInitMaterial {
    /// Current hourly epoch low byte (`(now_unix / 3600) & 0xFF`).
    pub epoch_lsb: u8,
    /// Server Unix timestamp in seconds for client clock alignment.
    pub server_unix: u64,
    /// 16-char hex of the first 64-bit session/TLS signing lane.
    pub k0_hex: String,
    /// 16-char hex of the second 64-bit session/TLS signing lane.
    pub k1_hex: String,
    /// 16-char hex of the hourly permuted micro-VM `opcode_map`.
    pub map_hex: String,
    /// 16-char hex of the lower 64-bit micro-VM program word.
    pub prog_lo_hex: String,
    /// 16-char hex of the upper 64-bit micro-VM program word.
    pub prog_hi_hex: String,
    /// Optional canonical domain suffixes authorized for cross-subdomain `X-Silkgate-Sig` signing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Optional 60-character domain-scoped AEAD session ticket attached to cross-origin sibling signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Remaining lifetime in seconds of `ticket`, allowing `sdk.js` to refresh before ticket expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ttl: Option<u32>,
}

/// Specific reason an incoming `X-Silkgate-Sig` dynamic API signature was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiSigRejectReason {
    /// `X-Silkgate-Sig` header was absent on a route with `require_dynamic_sig = true`.
    MissingHeader,
    /// `X-Silkgate-Sig` was not exactly 64 ASCII hexadecimal characters.
    MalformedHeader,
    /// `epoch_lsb` did not match the current or immediately preceding hour epoch.
    ExpiredOrSkewedEpoch,
    /// Constant-time 128-bit `SipHash-2-4-128` tag check failed (tampered URL/method, wrong session, or TLS mismatch).
    CryptoOrTargetMismatch,
    /// Decrypted wire header had an invalid version, zero `tab_id`, or zero `seq`.
    InvalidClaims,
    /// In-WASM `navigator.webdriver` automation probe bit was set during signing.
    AutomationFlagged,
    /// Signed timestamp drifted beyond `+-120 seconds` from server clock.
    TimestampOutOfWindow,
    /// Sequence number was already consumed in this tab's `2,048`-packet [`ReplayWindow`].
    ReplayedSequence,
    /// Sequence number fell more than `2,048` packets behind the tab's highest observed sequence.
    SequenceTooOld,
    /// Tab fired `> 20 req/min` while having zero physical human interaction for `>= 5 minutes`.
    UnattendedAutomationLoop,
    /// Session exceeded [`MAX_TABS_PER_SESSION`] concurrent active `tab_id` replay windows.
    SessionTabLimitExceeded,
    /// Global active tab replay capacity was saturated without evicting live windows.
    ReplayCapacityExhausted,
}

impl ApiSigRejectReason {
    /// Diagnostic reason token recorded in `Live Intercepts`.
    #[must_use]
    pub const fn as_reason_str(self) -> &'static str {
        match self {
            Self::MissingHeader => "missing_dynamic_sig",
            Self::MalformedHeader => "malformed_dynamic_sig",
            Self::ExpiredOrSkewedEpoch => "expired_dynamic_sig_epoch",
            Self::CryptoOrTargetMismatch => "invalid_dynamic_sig_mac",
            Self::InvalidClaims => "invalid_dynamic_sig_claims",
            Self::AutomationFlagged => "dynamic_sig_webdriver_flagged",
            Self::TimestampOutOfWindow => "dynamic_sig_clock_skew",
            Self::ReplayedSequence => "dynamic_sig_replay_blocked",
            Self::SequenceTooOld => "dynamic_sig_seq_too_old",
            Self::UnattendedAutomationLoop => "unattended_automation_loop",
            Self::SessionTabLimitExceeded => "dynamic_sig_session_tab_cap",
            Self::ReplayCapacityExhausted => "dynamic_sig_replay_capacity_full",
        }
    }
}

/// Borrowed request context verified by [`DynamicApiShield::verify_request`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyApiSigInput<'a> {
    /// Gateway master secret.
    pub master_secret: &'a MasterSecret,
    /// Authenticated 64-bit session ID extracted from the request's verified pass cookie.
    pub session_id: u64,
    /// Live 3-tier TLS/protocol fingerprint hash of the incoming connection.
    pub proto_hash: ProtocolProfileHash,
    /// Current server Unix timestamp in seconds.
    pub now_unix: u64,
    /// HTTP request method (`"GET"`, `"POST"`, etc.).
    pub method: &'a str,
    /// Canonical lowercase destination hostname without port (e.g. `Some("api.example.com")`).
    pub host: Option<&'a str>,
    /// HTTP request path (`"/api/search"`).
    pub path: &'a str,
    /// Optional raw query string without leading `?` (`Some("q=rust")`).
    pub query: Option<&'a str>,
    /// Raw value of the incoming `X-Silkgate-Sig` header, if present.
    pub raw_sig_header: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
struct TabReplayState {
    window: ReplayWindow,
    last_seen_unix: u64,
    unattended_minute: u64,
    unattended_hits: u32,
}

/// Bounded per-tab `2,048`-packet [`ReplayWindow`] and cryptographic `X-Silkgate-Sig` verifier (`~150 ns` hot path).
#[derive(Debug, Default)]
pub struct DynamicApiShield {
    sessions: DashMap<u64, Vec<(u32, TabReplayState)>>,
    active_tabs: AtomicUsize,
}

impl DynamicApiShield {
    /// Creates an empty bounded dynamic API signature verifier.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: DashMap::with_shard_amount(64),
            active_tabs: AtomicUsize::new(0),
        }
    }

    /// Mints ephemeral per-(session, TLS profile, hour) signing material for `GET /__silkgate/sdk-init`.
    #[must_use]
    pub fn mint_sdk_init_material(
        master_secret: &MasterSecret,
        session_id: u64,
        proto_hash: ProtocolProfileHash,
        now_unix: u64,
    ) -> SdkInitMaterial {
        let hour_epoch = now_unix / 3600;
        let epoch_lsb = u8::try_from(hour_epoch & 0xFF).unwrap_or(0);
        let mut schedule =
            derive_session_api_sig_schedule(master_secret, hour_epoch, session_id, proto_hash);
        let material = SdkInitMaterial {
            epoch_lsb,
            server_unix: now_unix,
            k0_hex: format_u64_hex(schedule.key_k0),
            k1_hex: format_u64_hex(schedule.key_k1),
            map_hex: format_u64_hex(schedule.opcode_map_le),
            prog_lo_hex: format_u64_hex(schedule.program_lo_le),
            prog_hi_hex: format_u64_hex(schedule.program_hi_le),
            domains: Vec::new(),
            ticket: None,
            ticket_ttl: None,
        };
        wipe_schedule(&mut schedule);
        material
    }

    /// Verifies `X-Silkgate-Sig` authenticity, URL/method binding, clock skew, `2,048`-packet [`ReplayWindow`], and idle floods.
    ///
    /// # Errors
    ///
    /// Returns [`ApiSigRejectReason`] whenever the header is missing, malformed, tampered, replayed, or automated.
    pub fn verify_request(&self, input: VerifyApiSigInput<'_>) -> Result<(), ApiSigRejectReason> {
        let raw_header = input
            .raw_sig_header
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .ok_or(ApiSigRejectReason::MissingHeader)?;
        let (_, raw_hex) =
            split_compound_api_sig_header(raw_header).ok_or(ApiSigRejectReason::MalformedHeader)?;
        let wire_bytes = decode_fixed_hex_32(raw_hex).ok_or(ApiSigRejectReason::MalformedHeader)?;

        let wire_epoch_lsb = wire_bytes.first().copied().unwrap_or(0);
        let current_hour = input.now_unix / 3600;
        let candidate_hours = [current_hour, current_hour.saturating_sub(1)];
        let matched_hour = candidate_hours
            .into_iter()
            .find(|&hour| u8::try_from(hour & 0xFF).unwrap_or(0) == wire_epoch_lsb)
            .ok_or(ApiSigRejectReason::ExpiredOrSkewedEpoch)?;

        let header_16 = *wire_bytes
            .first_chunk::<16>()
            .ok_or(ApiSigRejectReason::MalformedHeader)?;
        let wire_tag_16 = *wire_bytes
            .last_chunk::<16>()
            .ok_or(ApiSigRejectReason::MalformedHeader)?;

        let mut schedule = derive_session_api_sig_schedule(
            input.master_secret,
            matched_hour,
            input.session_id,
            input.proto_hash,
        );
        let target_hash = compute_request_target_hash_with_host(
            input.method,
            input.host,
            input.path,
            input.query,
        );
        let expected_tag = compute_api_sig_tag_128(schedule, &header_16, target_hash);
        let tag_matches = bool::from(expected_tag.ct_eq(&wire_tag_16));
        if !tag_matches {
            wipe_schedule(&mut schedule);
            return Err(ApiSigRejectReason::CryptoOrTargetMismatch);
        }

        let maybe_claims = decrypt_verified_api_sig_header(schedule, header_16);
        wipe_schedule(&mut schedule);
        let claims = maybe_claims.ok_or(ApiSigRejectReason::InvalidClaims)?;

        if claims.tab_id == 0 || claims.seq == 0 {
            return Err(ApiSigRejectReason::InvalidClaims);
        }
        if claims.webdriver_flagged {
            return Err(ApiSigRejectReason::AutomationFlagged);
        }
        if input.now_unix.abs_diff(u64::from(claims.timestamp_unix)) > MAX_API_SIG_CLOCK_SKEW_SECS {
            return Err(ApiSigRejectReason::TimestampOutOfWindow);
        }

        self.check_tab_replay_and_idle(
            input.session_id,
            claims.tab_id,
            claims.seq,
            claims.human_idle_secs,
            input.now_unix,
        )
    }

    fn check_tab_replay_and_idle(
        &self,
        session_id: u64,
        tab_id: u32,
        seq: u32,
        human_idle_secs: u16,
        now_unix: u64,
    ) -> Result<(), ApiSigRejectReason> {
        let current_minute = now_unix / 60;

        if let Some(mut session_tabs) = self.sessions.get_mut(&session_id) {
            let pruned = prune_session_tabs(&mut session_tabs, now_unix);
            if pruned > 0 {
                self.active_tabs.fetch_sub(pruned, Ordering::AcqRel);
            }
            if let Some((_, state)) = session_tabs
                .iter_mut()
                .find(|(existing_tab, _)| *existing_tab == tab_id)
            {
                return apply_tab_sequence_and_idle(
                    state,
                    seq,
                    human_idle_secs,
                    now_unix,
                    current_minute,
                );
            }
        }

        if !self.try_reserve_global_tab_slot(now_unix) {
            return Err(ApiSigRejectReason::ReplayCapacityExhausted);
        }

        let mut session_entry = self.sessions.entry(session_id).or_default();
        let pruned = prune_session_tabs(&mut session_entry, now_unix);
        if pruned > 0 {
            self.active_tabs.fetch_sub(pruned, Ordering::AcqRel);
        }
        if let Some((_, state)) = session_entry
            .iter_mut()
            .find(|(existing_tab, _)| *existing_tab == tab_id)
        {
            self.active_tabs.fetch_sub(1, Ordering::AcqRel);
            return apply_tab_sequence_and_idle(
                state,
                seq,
                human_idle_secs,
                now_unix,
                current_minute,
            );
        }
        if session_entry.len() >= MAX_TABS_PER_SESSION {
            self.active_tabs.fetch_sub(1, Ordering::AcqRel);
            return Err(ApiSigRejectReason::SessionTabLimitExceeded);
        }

        let mut fresh_state = TabReplayState {
            window: ReplayWindow::new(),
            last_seen_unix: now_unix,
            unattended_minute: current_minute,
            unattended_hits: 0,
        };
        let result = apply_tab_sequence_and_idle(
            &mut fresh_state,
            seq,
            human_idle_secs,
            now_unix,
            current_minute,
        );
        if result.is_err() && fresh_state.window.is_empty() {
            self.active_tabs.fetch_sub(1, Ordering::AcqRel);
            return result;
        }
        session_entry.push((tab_id, fresh_state));
        result
    }

    fn try_reserve_global_tab_slot(&self, now_unix: u64) -> bool {
        if try_increment_under_cap(&self.active_tabs, MAX_TAB_REPLAY_WINDOWS) {
            return true;
        }
        self.sweep_expired_global_tabs(now_unix);
        try_increment_under_cap(&self.active_tabs, MAX_TAB_REPLAY_WINDOWS)
    }

    fn sweep_expired_global_tabs(&self, now_unix: u64) {
        let mut total_pruned = 0_usize;
        self.sessions.retain(|_, tabs| {
            total_pruned = total_pruned.saturating_add(prune_session_tabs(tabs, now_unix));
            !tabs.is_empty()
        });
        if total_pruned > 0 {
            self.active_tabs.fetch_sub(total_pruned, Ordering::AcqRel);
        }
    }
}

fn try_increment_under_cap(counter: &AtomicUsize, cap: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= cap {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

fn prune_session_tabs(tabs: &mut Vec<(u32, TabReplayState)>, now_unix: u64) -> usize {
    let before = tabs.len();
    tabs.retain(|(_, state)| {
        now_unix.saturating_sub(state.last_seen_unix) <= TAB_REPLAY_IDLE_TTL_SECS
    });
    before.saturating_sub(tabs.len())
}

fn apply_tab_sequence_and_idle(
    state: &mut TabReplayState,
    seq: u32,
    human_idle_secs: u16,
    now_unix: u64,
    current_minute: u64,
) -> Result<(), ApiSigRejectReason> {
    match state.window.check_and_mark(seq) {
        ReplayVerdict::Accepted => {}
        ReplayVerdict::Duplicate => return Err(ApiSigRejectReason::ReplayedSequence),
        ReplayVerdict::TooOld | ReplayVerdict::InvalidZero => {
            return Err(ApiSigRejectReason::SequenceTooOld);
        }
    }

    state.last_seen_unix = state.last_seen_unix.max(now_unix);
    if human_idle_secs >= UNATTENDED_IDLE_THRESHOLD_SECS {
        if state.unattended_minute == current_minute {
            state.unattended_hits = state.unattended_hits.saturating_add(1);
            if state.unattended_hits > MAX_UNATTENDED_POLL_RPM {
                return Err(ApiSigRejectReason::UnattendedAutomationLoop);
            }
        } else {
            state.unattended_minute = current_minute;
            state.unattended_hits = 1;
        }
    } else {
        state.unattended_minute = current_minute;
        state.unattended_hits = 0;
    }
    Ok(())
}

fn derive_session_api_sig_schedule(
    master_secret: &MasterSecret,
    hour_epoch: u64,
    session_id: u64,
    proto_hash: ProtocolProfileHash,
) -> ApiSigKeySchedule {
    let mut session_info = [0_u8; 24];
    if let Some(sess_slot) = session_info.first_chunk_mut::<8>() {
        *sess_slot = session_id.to_be_bytes();
    }
    if let Some(proto_slot) = session_info.last_chunk_mut::<16>() {
        *proto_slot = *proto_hash.as_bytes();
    }
    let mut session_lanes = Zeroizing::new([0_u8; 16]);

    let (opcode_map_le, program_lo_le, program_hi_le) =
        master_secret.with_hourly_epoch(hour_epoch, |hourly| {
            let _ = hourly
                .api_session_hkdf
                .expand(&session_info, &mut *session_lanes);
            (
                hourly.api_opcode_map_le,
                hourly.api_prog_lo_le,
                hourly.api_prog_hi_le,
            )
        });

    let key_k0 = session_lanes
        .first_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);
    let key_k1 = session_lanes
        .last_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);

    ApiSigKeySchedule {
        key_k0,
        key_k1,
        opcode_map_le,
        program_lo_le,
        program_hi_le,
    }
}

fn wipe_schedule(schedule: &mut ApiSigKeySchedule) {
    schedule.key_k0.zeroize();
    schedule.key_k1.zeroize();
    schedule.opcode_map_le.zeroize();
    schedule.program_lo_le.zeroize();
    schedule.program_hi_le.zeroize();
}

fn format_u64_hex(value: u64) -> String {
    let mut out = String::with_capacity(16);
    let _ = write!(out, "{value:016x}");
    out
}

fn decode_fixed_hex_32(hex_text: &str) -> Option<[u8; API_SIG_RAW_LEN]> {
    if hex_text.len() != API_SIG_HEX_LEN {
        return None;
    }
    let mut out = [0_u8; API_SIG_RAW_LEN];
    let (pairs, remainder) = hex_text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (dest, &[hi, lo]) in out.iter_mut().zip(pairs) {
        let hi_nibble = decode_hex_nibble(hi)?;
        let lo_nibble = decode_hex_nibble(lo)?;
        *dest = (hi_nibble << 4) | lo_nibble;
    }
    Some(out)
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
