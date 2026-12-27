//! Bounded sharded-concurrent NAT-safe per-session (`(session_id, route_index)`) fixed-minute rate limiter.

use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;

/// Maximum `(session_id, route_index)` minute buckets retained in [`SessionRouteRateLimiter`].
const MAX_SESSION_RATE_BUCKETS: usize = 32_768;

/// Verdict returned by [`SessionRouteRateLimiter::check_and_increment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRateVerdict {
    /// Request fits within this session's per-route minute budget.
    Allowed,
    /// Session exceeded `session_rpm` on this route; retry after `retry_after_secs` (`1..=60`).
    RateLimited {
        /// Seconds remaining until the next 60-second bucket resets.
        retry_after_secs: u32,
    },
}

#[derive(Debug, Clone, Copy)]
struct MinuteCounter {
    minute_epoch: u64,
    hits: u32,
}

/// Bounded sharded-concurrent NAT-safe per-session (`(session_id, route_index)`) fixed-minute rate limiter.
#[derive(Debug)]
pub struct SessionRouteRateLimiter {
    buckets: DashMap<(u64, u16), MinuteCounter>,
    approx_buckets: AtomicUsize,
}

impl Default for SessionRouteRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionRouteRateLimiter {
    /// Creates an empty bounded session rate limiter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: DashMap::with_shard_amount(64),
            approx_buckets: AtomicUsize::new(0),
        }
    }

    /// Checks and increments `(session_id, route_index)` against `limit_rpm` at `now_unix`.
    #[must_use]
    pub fn check_and_increment(
        &self,
        session_id: u64,
        route_index: u16,
        limit_rpm: u32,
        now_unix: u64,
    ) -> SessionRateVerdict {
        let retry_after_secs =
            u32::try_from(60_u64.saturating_sub(now_unix % 60).max(1)).unwrap_or(60);
        if limit_rpm == 0 {
            return SessionRateVerdict::RateLimited { retry_after_secs };
        }
        let current_minute = now_unix / 60;
        let key = (session_id, route_index);

        if let Some(mut existing) = self.buckets.get_mut(&key) {
            if existing.minute_epoch != current_minute {
                existing.minute_epoch = current_minute;
                existing.hits = 1;
                return SessionRateVerdict::Allowed;
            }
            if existing.hits >= limit_rpm {
                return SessionRateVerdict::RateLimited { retry_after_secs };
            }
            existing.hits = existing.hits.saturating_add(1);
            return SessionRateVerdict::Allowed;
        }

        if self.approx_buckets.load(Ordering::Relaxed) >= MAX_SESSION_RATE_BUCKETS {
            self.buckets
                .retain(|_, bucket| bucket.minute_epoch >= current_minute);
            let remaining = self.buckets.len();
            self.approx_buckets.store(remaining, Ordering::Relaxed);
            if remaining >= MAX_SESSION_RATE_BUCKETS {
                return SessionRateVerdict::RateLimited { retry_after_secs };
            }
        }

        let mut verdict = SessionRateVerdict::Allowed;
        let mut inserted_new = false;
        self.buckets
            .entry(key)
            .and_modify(|existing| {
                if existing.minute_epoch != current_minute {
                    existing.minute_epoch = current_minute;
                    existing.hits = 1;
                } else if existing.hits >= limit_rpm {
                    verdict = SessionRateVerdict::RateLimited { retry_after_secs };
                } else {
                    existing.hits = existing.hits.saturating_add(1);
                }
            })
            .or_insert_with(|| {
                inserted_new = true;
                MinuteCounter {
                    minute_epoch: current_minute,
                    hits: 1,
                }
            });
        if inserted_new {
            self.approx_buckets.fetch_add(1, Ordering::Relaxed);
        }
        verdict
    }
}
