//! In-place `O(1)` challenge lifecycle correlation (`challenge_*` -> `passed_*` / `failed_challenge`)
//! within the bounded 200-entry [`GatewayMetrics`] intercept ring buffer (`~50 ns`, zero extra heap maps).

use std::sync::atomic::Ordering;

use silkgate_proto::GateLevel;

use super::metrics::GatewayMetrics;

/// Maximum age (`120 seconds`) of an un-decrypted challenge attempt correlated by client IP fallback.
const UNDECRYPTED_FAIL_CORRELATION_SECS: u64 = 120;

/// Verification outcome applied in-place to an active [`super::metrics::InterceptRecord`] upon `POST /__silkgate/verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeResolution {
    /// Visitor solved the challenge (`Silent` or `Checkbox`) and received a pass cookie.
    Passed(GateLevel),
    /// Level 1 `Silent` submission escalated to Level 2 `Checkbox` carrying `next_nonce` and optional internal forensic code.
    Escalated {
        /// Fresh 64-bit challenge nonce issued for the interactive checkbox step.
        next_nonce: u64,
        /// Current Unix timestamp in seconds (restarts the 2-minute interactive window).
        now_unix: u64,
        /// Admin-only internal probe signal that triggered the `Silent -> Checkbox` step-up.
        detail: Option<&'static str>,
    },
    /// Submission failed cryptographic, micro-VM, `PoW`, or physical interaction verification.
    Rejected {
        /// Admin-only internal forensic code identifying which verification invariant rejected the submission.
        detail: Option<&'static str>,
    },
}

impl GatewayMetrics {
    /// Associates an issued 64-bit `challenge_nonce` with a newly recorded intercept `record_id`.
    pub fn bind_challenge_nonce(&self, record_id: u64, nonce: u64) {
        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in ring.iter_mut().rev() {
            if record.id == record_id {
                record.challenge_nonce = Some(nonce);
                return;
            }
        }
    }

    /// Associates an issued `challenge_nonce` from `GET /__silkgate/challenge?return_to=...`
    /// (`ForwardAuth` subrequest flow) with the newest unattached pending challenge for `(client_ip, host, path)`,
    /// returning `true` when an existing pending `ForwardAuth` challenge record was matched.
    pub fn bind_recent_pending_challenge_nonce(
        &self,
        client_ip: &str,
        host: &str,
        path: &str,
        nonce: u64,
    ) -> bool {
        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in ring.iter_mut().rev() {
            let is_pending_challenge =
                record.action == "challenge_silent" || record.action == "challenge_checkbox";
            let host_matches =
                record.host.is_empty() || host.is_empty() || record.host.eq_ignore_ascii_case(host);
            if is_pending_challenge
                && record.challenge_nonce.is_none()
                && record.client_ip == client_ip
                && host_matches
                && record.path == path
            {
                record.challenge_nonce = Some(nonce);
                return true;
            }
        }
        false
    }

    /// Updates the matching [`super::metrics::InterceptRecord`] in-place when `POST /__silkgate/verify`
    /// resolves `nonce` as passed, escalated to checkbox, or rejected, returning its `record.id`.
    pub fn resolve_challenge_nonce(
        &self,
        nonce: u64,
        resolution: ChallengeResolution,
    ) -> Option<u64> {
        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in ring.iter_mut().rev() {
            if record.challenge_nonce == Some(nonce) {
                let matched_id = record.id;
                match resolution {
                    ChallengeResolution::Passed(GateLevel::Checkbox) => {
                        "passed_checkbox".clone_into(&mut record.action);
                        record.challenge_nonce = None;
                    }
                    ChallengeResolution::Passed(GateLevel::Silent | GateLevel::Exempt) => {
                        "passed_silent".clone_into(&mut record.action);
                        record.challenge_nonce = None;
                    }
                    ChallengeResolution::Escalated {
                        next_nonce,
                        now_unix,
                        detail,
                    } => {
                        "challenge_checkbox".clone_into(&mut record.action);
                        record.timestamp_unix = now_unix;
                        record.challenge_nonce = Some(next_nonce);
                        if let Some(code) = detail {
                            record.verify_detail = Some(code.to_owned());
                        }
                    }
                    ChallengeResolution::Rejected { detail } => {
                        "failed_challenge".clone_into(&mut record.action);
                        record.challenge_nonce = None;
                        if let Some(code) = detail {
                            record.verify_detail = Some(code.to_owned());
                        }
                    }
                }
                drop(ring);
                self.persist_generation.fetch_add(1, Ordering::Relaxed);
                return Some(matched_id);
            }
        }
        None
    }

    /// Attaches an admin forensic failure code to the newest active pending challenge from `client_ip`
    /// when `POST /__silkgate/verify` fails prior to `challenge_token` decryption (e.g., cross-tool TLS
    /// token export, malformed proof hex, or subnet rate limit), returning its `record.id`.
    pub fn resolve_recent_pending_by_ip(
        &self,
        client_ip: &str,
        now_unix: u64,
        detail: &'static str,
    ) -> Option<u64> {
        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for record in ring.iter_mut().rev() {
            let is_pending =
                record.action == "challenge_silent" || record.action == "challenge_checkbox";
            let is_recent =
                now_unix.saturating_sub(record.timestamp_unix) <= UNDECRYPTED_FAIL_CORRELATION_SECS;
            if is_pending && is_recent && record.client_ip == client_ip {
                let matched_id = record.id;
                "failed_challenge".clone_into(&mut record.action);
                record.challenge_nonce = None;
                record.verify_detail = Some(detail.to_owned());
                drop(ring);
                self.persist_generation.fetch_add(1, Ordering::Relaxed);
                return Some(matched_id);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use silkgate_proto::GateLevel;

    use super::*;
    use crate::core::metrics::InterceptEvent;

    #[test]
    fn challenge_lifecycle_updates_silent_escalation_pass_and_rejection_with_forensics() {
        let metrics = GatewayMetrics::new();
        let id1 = metrics.record_intercept(InterceptEvent {
            timestamp_unix: 100,
            client_ip: "198.51.100.7",
            host: "docs.example.com",
            method: "GET",
            path: "/docs",
            user_agent: "Mozilla/5.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "challenge_silent",
            network: None,
        });
        metrics.bind_challenge_nonce(id1, 0xAAAA);

        assert_eq!(
            metrics.resolve_challenge_nonce(
                0xAAAA,
                ChallengeResolution::Escalated {
                    next_nonce: 0xBBBB,
                    now_unix: 101,
                    detail: Some("cdp_devtools_attached"),
                },
            ),
            Some(id1)
        );
        let after_escalate = metrics.recent_intercepts();
        assert_eq!(
            after_escalate.first().map(|r| r.action.as_str()),
            Some("challenge_checkbox")
        );
        assert_eq!(
            after_escalate
                .first()
                .and_then(|r| r.verify_detail.as_deref()),
            Some("cdp_devtools_attached")
        );

        assert_eq!(
            metrics
                .resolve_challenge_nonce(0xBBBB, ChallengeResolution::Passed(GateLevel::Checkbox)),
            Some(id1)
        );
        let after_pass = metrics.recent_intercepts();
        assert_eq!(
            after_pass.first().map(|r| r.action.as_str()),
            Some("passed_checkbox")
        );
        assert_eq!(
            after_pass.first().and_then(|r| r.verify_detail.as_deref()),
            Some("cdp_devtools_attached")
        );

        // Replayed nonce after pass must NOT overwrite `passed_checkbox` back to `failed_challenge`.
        assert!(
            metrics
                .resolve_challenge_nonce(
                    0xBBBB,
                    ChallengeResolution::Rejected {
                        detail: Some("nonce_replayed")
                    }
                )
                .is_none()
        );
        assert_eq!(
            metrics
                .recent_intercepts()
                .first()
                .map(|r| r.action.as_str()),
            Some("passed_checkbox")
        );
    }

    #[test]
    fn undecrypted_token_failure_correlates_to_recent_pending_ip_record() {
        let metrics = GatewayMetrics::new();
        let id = metrics.record_intercept(InterceptEvent {
            timestamp_unix: 500,
            client_ip: "203.0.113.9",
            host: "",
            method: "GET",
            path: "/login",
            user_agent: "Mozilla/5.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "challenge_checkbox",
            network: None,
        });
        metrics.bind_challenge_nonce(id, 0x1234);

        assert_eq!(
            metrics.resolve_recent_pending_by_ip(
                "203.0.113.9",
                510,
                "token_invalid_or_tls_mismatch"
            ),
            Some(id)
        );
        let items = metrics.recent_intercepts();
        assert_eq!(
            items.first().map(|r| r.action.as_str()),
            Some("failed_challenge")
        );
        assert_eq!(
            items.first().and_then(|r| r.verify_detail.as_deref()),
            Some("token_invalid_or_tls_mismatch")
        );
    }
}
