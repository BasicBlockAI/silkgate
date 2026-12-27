//! Subnet-aware brute-force rate limiting, per-subnet concurrency serialization (`<= 2` queued),
//! global `PBKDF2` bulkhead semaphore, and bounded server-side session logout revocation table.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

const MAX_LOGIN_FAILURES: u32 = 5;
const LOGIN_LOCKOUT_SECS: u64 = 300;
const BUSY_RETRY_AFTER_SECS: u64 = 5;
const MAX_TRACKED_LOGIN_IPS: usize = 4_096;
const MAX_SUBNET_CONCURRENT_QUEUE: u32 = 2;
const MAX_GLOBAL_CONCURRENT_PBKDF2: usize = 4;
const PBKDF2_BULKHEAD_WAIT: Duration = Duration::from_millis(1_500);
const MAX_REVOKED_SESSIONS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LoginRateKey {
    V4(u32),
    V6Subnet64(u64),
}

impl LoginRateKey {
    const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(u32::from_be_bytes(v4.octets())),
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    Self::V4(u32::from_be_bytes(mapped_v4.octets()))
                } else {
                    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = v6.octets();
                    Self::V6Subnet64(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct LoginAttemptWindow {
    failures: u32,
    window_started_unix: u64,
    locked_until_unix: u64,
}

#[derive(Debug)]
struct SubnetLoginSlot {
    serial_turn: Arc<AsyncMutex<()>>,
    queued_count: AtomicU32,
    window: Mutex<LoginAttemptWindow>,
}

impl SubnetLoginSlot {
    fn new(now_unix: u64) -> Self {
        Self {
            serial_turn: Arc::new(AsyncMutex::new(())),
            queued_count: AtomicU32::new(0),
            window: Mutex::new(LoginAttemptWindow {
                failures: 0,
                window_started_unix: now_unix,
                locked_until_unix: 0,
            }),
        }
    }

    fn active_lockout_remaining(&self, now_unix: u64) -> Option<u64> {
        let guard = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.locked_until_unix > now_unix)
            .then(|| guard.locked_until_unix.saturating_sub(now_unix).max(1))
    }

    fn is_expired_and_idle(&self, now_unix: u64) -> bool {
        if self.queued_count.load(Ordering::Acquire) > 0 {
            return false;
        }
        let guard = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.locked_until_unix <= now_unix
            && now_unix.saturating_sub(guard.window_started_unix) >= LOGIN_LOCKOUT_SECS
    }

    fn is_unlocked_and_idle(&self, now_unix: u64) -> bool {
        if self.queued_count.load(Ordering::Acquire) > 0 {
            return false;
        }
        let guard = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.locked_until_unix <= now_unix
    }
}

struct SubnetQueueDropGuard {
    slot: Arc<SubnetLoginSlot>,
}

impl Drop for SubnetQueueDropGuard {
    fn drop(&mut self) {
        self.slot.queued_count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII lease serializing per-subnet password verification and bounding global `PBKDF2` concurrency.
pub(super) struct Pbkdf2ExecutionGuard {
    _queue_guard: SubnetQueueDropGuard,
    _subnet_turn: OwnedMutexGuard<()>,
    _bulkhead_permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, Copy)]
struct RevokedEntry {
    session_salt: [u8; 16],
    issued_at_unix: u64,
    expires_at_unix: u64,
}

#[derive(Debug, Default)]
struct RevokedSessionTable {
    min_issued_at_unix: u64,
    entries: VecDeque<RevokedEntry>,
}

/// Brute-force rate limiter, `PBKDF2` concurrency bulkhead, and logout revocation tracker.
#[derive(Debug)]
pub(super) struct AdminAuthGuard {
    login_slots: DashMap<LoginRateKey, Arc<SubnetLoginSlot>>,
    pbkdf2_bulkhead: Arc<Semaphore>,
    revoked_sessions: Mutex<RevokedSessionTable>,
}

impl Default for AdminAuthGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl AdminAuthGuard {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            login_slots: DashMap::new(),
            pbkdf2_bulkhead: Arc::new(Semaphore::new(MAX_GLOBAL_CONCURRENT_PBKDF2)),
            revoked_sessions: Mutex::new(RevokedSessionTable::default()),
        }
    }

    pub(super) fn reset_after_password_rotation(&self) {
        for item in &self.login_slots {
            let mut guard = item
                .value()
                .window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.failures = 0;
            guard.locked_until_unix = 0;
        }
        let mut guard = self
            .revoked_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = RevokedSessionTable::default();
    }

    /// Acquires a serialized per-subnet slot (`<= 1` active + `1` waiting) and an owned global `PBKDF2`
    /// bulkhead permit (`'static`, movable into `spawn_blocking`), re-checking subnet lockout after
    /// queueing so concurrent or cancelled HTTP/2 bursts can neither bypass the 5-attempt cap nor
    /// starve Tokio's blocking pool.
    pub(super) async fn acquire_pbkdf2_slot(
        &self,
        client_ip: IpAddr,
        now_unix: u64,
    ) -> Result<Pbkdf2ExecutionGuard, u64> {
        if let Some(retry_after) = self.check_lockout(client_ip, now_unix) {
            return Err(retry_after);
        }

        let Some(slot) = self.get_or_insert_slot(client_ip, now_unix) else {
            return Err(LOGIN_LOCKOUT_SECS);
        };

        let mut current = slot.queued_count.load(Ordering::Acquire);
        loop {
            if current >= MAX_SUBNET_CONCURRENT_QUEUE {
                return Err(BUSY_RETRY_AFTER_SECS);
            }
            match slot.queued_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let queue_guard = SubnetQueueDropGuard {
            slot: Arc::clone(&slot),
        };

        let subnet_turn = Arc::clone(&slot.serial_turn).lock_owned().await;
        if let Some(retry_after) = slot.active_lockout_remaining(now_unix) {
            return Err(retry_after);
        }

        let Ok(Ok(bulkhead_permit)) = tokio::time::timeout(
            PBKDF2_BULKHEAD_WAIT,
            Arc::clone(&self.pbkdf2_bulkhead).acquire_owned(),
        )
        .await
        else {
            return Err(BUSY_RETRY_AFTER_SECS);
        };

        Ok(Pbkdf2ExecutionGuard {
            _queue_guard: queue_guard,
            _subnet_turn: subnet_turn,
            _bulkhead_permit: bulkhead_permit,
        })
    }

    pub(super) fn clear_failures(&self, client_ip: IpAddr) {
        let key = LoginRateKey::from_ip(client_ip);
        if let Some(slot) = self.login_slots.get(&key) {
            let mut guard = slot
                .window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.failures = 0;
            guard.locked_until_unix = 0;
        }
    }

    pub(super) fn check_lockout(&self, client_ip: IpAddr, now_unix: u64) -> Option<u64> {
        let key = LoginRateKey::from_ip(client_ip);
        if let Some(slot) = self.login_slots.get(&key) {
            return slot.active_lockout_remaining(now_unix);
        }
        if self.login_slots.len() >= MAX_TRACKED_LOGIN_IPS {
            self.prune_expired_windows(now_unix);
            if self.login_slots.len() >= MAX_TRACKED_LOGIN_IPS
                && self
                    .login_slots
                    .iter()
                    .all(|item| !item.value().is_unlocked_and_idle(now_unix))
            {
                return Some(LOGIN_LOCKOUT_SECS);
            }
        }
        None
    }

    pub(super) fn record_failure(&self, client_ip: IpAddr, now_unix: u64) {
        let Some(slot) = self.get_or_insert_slot(client_ip, now_unix) else {
            return;
        };
        let mut window = slot
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now_unix.saturating_sub(window.window_started_unix) >= LOGIN_LOCKOUT_SECS {
            window.failures = 0;
            window.window_started_unix = now_unix;
            window.locked_until_unix = 0;
        }
        window.failures = window.failures.saturating_add(1);
        if window.failures >= MAX_LOGIN_FAILURES {
            window.locked_until_unix = now_unix.saturating_add(LOGIN_LOCKOUT_SECS);
        }
    }

    /// Clamps a newly minted session's `issued_at` timestamp at or above `min_issued_at_unix` so
    /// same-second re-login after revocation-table eviction is never falsely rejected.
    #[must_use]
    pub(super) fn clamp_new_session_issue_time(&self, now_unix: u64) -> u64 {
        let guard = self
            .revoked_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        now_unix.max(guard.min_issued_at_unix)
    }

    #[must_use]
    pub(super) fn is_session_allowed(&self, session_salt: &[u8; 16], issued_at_unix: u64) -> bool {
        let guard = self
            .revoked_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if issued_at_unix < guard.min_issued_at_unix {
            return false;
        }
        !guard
            .entries
            .iter()
            .any(|entry| &entry.session_salt == session_salt)
    }

    pub(super) fn revoke_session(
        &self,
        session_salt: [u8; 16],
        issued_at_unix: u64,
        expires_at_unix: u64,
        now_unix: u64,
    ) {
        let mut guard = self
            .revoked_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .retain(|entry| entry.expires_at_unix >= now_unix);
        if guard
            .entries
            .iter()
            .any(|entry| entry.session_salt == session_salt)
        {
            return;
        }
        if guard.entries.len() >= MAX_REVOKED_SESSIONS
            && let Some(evicted) = guard.entries.pop_front()
        {
            guard.min_issued_at_unix = guard
                .min_issued_at_unix
                .max(evicted.issued_at_unix.saturating_add(1));
        }
        guard.entries.push_back(RevokedEntry {
            session_salt,
            issued_at_unix,
            expires_at_unix,
        });
    }

    fn get_or_insert_slot(&self, client_ip: IpAddr, now_unix: u64) -> Option<Arc<SubnetLoginSlot>> {
        let key = LoginRateKey::from_ip(client_ip);
        if let Some(existing) = self.login_slots.get(&key) {
            return Some(Arc::clone(existing.value()));
        }
        if self.login_slots.len() >= MAX_TRACKED_LOGIN_IPS {
            self.prune_expired_windows(now_unix);
            if self.login_slots.len() >= MAX_TRACKED_LOGIN_IPS {
                let victim = self
                    .login_slots
                    .iter()
                    .find(|item| item.value().is_unlocked_and_idle(now_unix))
                    .map(|item| *item.key());
                let victim_key = victim?;
                self.login_slots.remove(&victim_key);
            }
        }
        let entry = self
            .login_slots
            .entry(key)
            .or_insert_with(|| Arc::new(SubnetLoginSlot::new(now_unix)));
        Some(Arc::clone(entry.value()))
    }

    fn prune_expired_windows(&self, now_unix: u64) {
        self.login_slots
            .retain(|_, slot| !slot.is_expired_and_idle(now_unix));
    }
}
