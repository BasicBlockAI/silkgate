//! Constant-time `PBKDF2-HMAC-SHA384` login verification, AEAD session revocation, and online password rotation.

use std::net::IpAddr;
use std::sync::Arc;

use aws_lc_rs::pbkdf2;
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::credential_file::{
    build_hashed_record, load_record_from_disk, persist_record_atomic_0600, read_file_stamp,
    unix_now_secs,
};
use super::credentials::{AdminCredentialManager, AdminLoginOutcome, AdminPasswordChangeOutcome};
use super::session_crypto::{
    mint_admin_session_token, mint_admin_session_token_with_ttl, verify_admin_session_token,
};
use crate::config::MasterSecret;

impl AdminCredentialManager {
    /// Verifies `username` and `password` in constant time on Tokio's blocking pool, enforcing
    /// per-subnet serialized concurrency, global `PBKDF2` bulkheads, and brute-force cooldowns.
    pub async fn verify_login(
        &self,
        master: &MasterSecret,
        client_ip: IpAddr,
        provided_username: &str,
        provided_password: Zeroizing<String>,
    ) -> AdminLoginOutcome {
        let now_unix = unix_now_secs();
        let pbkdf2_slot = match self.guard.acquire_pbkdf2_slot(client_ip, now_unix).await {
            Ok(slot) => slot,
            Err(retry_after_secs) => {
                return AdminLoginOutcome::RateLimited { retry_after_secs };
            }
        };

        self.reload_if_modified();
        let record = self.active.load_full();
        let verified_hash = record.password_hash;
        let username_input = Zeroizing::new(provided_username.trim().to_owned());
        let guard_ref = Arc::clone(&self.guard);

        let verified = tokio::task::spawn_blocking(move || {
            let _owned_slot = pbkdf2_slot;
            let password_ok = pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA384,
                record.iterations,
                &record.salt,
                provided_password.as_bytes(),
                &record.password_hash,
            )
            .is_ok();

            let provided_user_digest = Sha384::digest(username_input.as_bytes());
            let expected_user_digest = Sha384::digest(record.username.as_bytes());
            let user_ok = provided_user_digest
                .ct_eq(&expected_user_digest)
                .unwrap_u8()
                == 1;

            let ok = password_ok && user_ok;
            if ok {
                guard_ref.clear_failures(client_ip);
            } else {
                guard_ref.record_failure(client_ip, unix_now_secs());
            }
            ok
        })
        .await
        .unwrap_or(false);

        if verified {
            let current = self.active.load();
            if current.password_hash.ct_eq(&verified_hash).unwrap_u8() == 0 {
                return AdminLoginOutcome::InvalidCredentials;
            }
            let issued_unix = self.guard.clamp_new_session_issue_time(unix_now_secs());
            let session_token = mint_admin_session_token(master, &verified_hash, issued_unix);
            AdminLoginOutcome::Authenticated { session_token }
        } else {
            AdminLoginOutcome::InvalidCredentials
        }
    }

    /// Verifies a stateless AEAD `__sg_admin_sess` cookie token against the active password hash
    /// and the bounded server-side logout revocation table.
    #[must_use]
    pub fn verify_session_token(&self, master: &MasterSecret, raw_token: &str) -> bool {
        self.reload_if_modified();
        let current = self.active.load();
        let Some(verified) =
            verify_admin_session_token(master, &current.password_hash, raw_token, unix_now_secs())
        else {
            return false;
        };
        self.guard
            .is_session_allowed(&verified.session_salt, verified.issued_at_unix)
    }

    /// Immediately revokes a verified `__sg_admin_sess` cookie token on the server during `POST /api/auth/logout`.
    pub fn revoke_session_token(&self, master: &MasterSecret, raw_token: &str) {
        self.reload_if_modified();
        let now_unix = unix_now_secs();
        let current = self.active.load();
        let Some(verified) =
            verify_admin_session_token(master, &current.password_hash, raw_token, now_unix)
        else {
            return;
        };
        self.guard.revoke_session(
            verified.session_salt,
            verified.issued_at_unix,
            verified.expires_at_unix,
            now_unix,
        );
    }

    /// Mints a short-lived local CLI session token from already-opened `0600` credentials (`silkgate top`).
    #[must_use]
    pub(crate) fn mint_ephemeral_cli_session(
        &self,
        master: &MasterSecret,
        ttl_secs: u64,
    ) -> String {
        self.reload_if_modified();
        let current = self.active.load();
        let issued_unix = self.guard.clamp_new_session_issue_time(unix_now_secs());
        mint_admin_session_token_with_ttl(master, &current.password_hash, issued_unix, ttl_secs)
    }

    /// Checks whether `client_ip` (or its IPv6 `/64` subnet) is currently cooling down from failed auth attempts.
    #[must_use]
    pub fn check_auth_lockout(&self, client_ip: IpAddr) -> Option<u64> {
        self.guard.check_lockout(client_ip, unix_now_secs())
    }

    /// Records a failed Bearer-token authentication attempt against `client_ip`'s brute-force budget.
    pub fn record_auth_failure(&self, client_ip: IpAddr) {
        self.guard.record_failure(client_ip, unix_now_secs());
    }

    /// Verifies `current_password` on Tokio's blocking pool, atomically rotates `admin.cred` (`0600`)
    /// with a fresh 32-byte CSPRNG salt, revokes all prior sessions in `0 ms`, and mints a fresh session token.
    pub async fn change_password(
        &self,
        master: &MasterSecret,
        client_ip: IpAddr,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
    ) -> AdminPasswordChangeOutcome {
        let char_count = new_password.chars().count();
        if new_password.trim().is_empty() || char_count < 12 {
            return AdminPasswordChangeOutcome::WeakNewPassword("password_too_short");
        }
        if new_password.len() > 128 {
            return AdminPasswordChangeOutcome::WeakNewPassword("password_too_long");
        }

        let now_unix = unix_now_secs();
        let pbkdf2_slot = match self.guard.acquire_pbkdf2_slot(client_ip, now_unix).await {
            Ok(slot) => slot,
            Err(retry_after_secs) => {
                return AdminPasswordChangeOutcome::RateLimited { retry_after_secs };
            }
        };

        let backing_path = self.backing_path.clone();
        let active_swap = Arc::clone(&self.active);
        let stamp_ref = Arc::clone(&self.last_stamp);
        let mutation_lock = Arc::clone(&self.mutation_lock);
        let guard_ref = Arc::clone(&self.guard);

        let blocking_res = tokio::task::spawn_blocking(move || {
            let _owned_slot = pbkdf2_slot;
            let _serial = mutation_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(path) = backing_path.as_deref() {
                let disk_stamp = read_file_stamp(path);
                let stamp_changed = stamp_ref.lock().is_ok_and(|guard| *guard != disk_stamp);
                if stamp_changed && let Ok(fresh) = load_record_from_disk(path) {
                    let prev_hash = active_swap.load().password_hash;
                    let pw_changed = prev_hash.ct_eq(&fresh.password_hash).unwrap_u8() == 0;
                    active_swap.store(Arc::new(fresh));
                    if let Ok(mut guard) = stamp_ref.lock() {
                        *guard = read_file_stamp(path);
                    }
                    if pw_changed {
                        guard_ref.reset_after_password_rotation();
                    }
                }
            }
            let active_record = active_swap.load_full();
            let current_ok = pbkdf2::verify(
                pbkdf2::PBKDF2_HMAC_SHA384,
                active_record.iterations,
                &active_record.salt,
                current_password.as_bytes(),
                &active_record.password_hash,
            )
            .is_ok();
            if !current_ok {
                guard_ref.record_failure(client_ip, unix_now_secs());
                return Ok(None);
            }

            let updated_record = build_hashed_record(
                active_record.entry_path.clone(),
                active_record.username.clone(),
                new_password.as_str(),
                active_record.iterations.get(),
            )
            .map_err(|err| err.to_string())?;

            if let Some(path) = backing_path.as_deref() {
                persist_record_atomic_0600(path, &updated_record).map_err(|err| err.to_string())?;
            }
            let stamp = backing_path.as_deref().and_then(read_file_stamp);
            let updated_hash = updated_record.password_hash;
            active_swap.store(Arc::new(updated_record));
            if let Ok(mut guard) = stamp_ref.lock() {
                *guard = stamp;
            }
            guard_ref.reset_after_password_rotation();
            Ok::<_, String>(Some(updated_hash))
        })
        .await;

        match blocking_res {
            Ok(Ok(Some(updated_hash))) => {
                let session_token =
                    mint_admin_session_token(master, &updated_hash, unix_now_secs());
                AdminPasswordChangeOutcome::Updated { session_token }
            }
            Ok(Ok(None)) => AdminPasswordChangeOutcome::InvalidCurrentPassword,
            Ok(Err(err)) => AdminPasswordChangeOutcome::PersistenceFailed(err),
            Err(_) => AdminPasswordChangeOutcome::PersistenceFailed(String::from(
                "password worker task cancelled",
            )),
        }
    }
}
