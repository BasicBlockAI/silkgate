//! Core telemetry data transfer structs, atomic crawler/ASN buckets, and rolling 60-second window.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use silkgate_proto::BotAction;

use super::asn::{AsnTelemetryItem, AsnTrafficOutcome, IpNetworkIdentity};
use super::country::CountryTelemetryItem;
use super::gearbox::GearboxTelemetrySnapshot;
use super::metrics_trends::TrendsSnapshot;

/// Single intercepted, challenged, or blocked request entry displayed in the Admin UI & `silkgate top`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptRecord {
    /// Monotonically increasing sequence identifier.
    pub id: u64,
    /// Unix timestamp in seconds.
    pub timestamp_unix: u64,
    /// Resolved client IP address.
    pub client_ip: String,
    /// Autonomous System Number (`AS24940` -> `Some(24940)`), if offline ASN MMDB is loaded.
    #[serde(default)]
    pub asn: Option<u32>,
    /// Autonomous System organization label (`<= 48` characters, empty when unknown).
    #[serde(default)]
    pub as_org: String,
    /// 2-letter uppercase ISO country code (`"DE"`, `"CN"`, empty when unknown).
    #[serde(default)]
    pub country: String,
    /// True if classified as a cloud datacenter / VPS hosting ASN.
    #[serde(default)]
    pub is_datacenter: bool,
    /// Normalized virtual-host domain (`"blog.example.com"`, empty when unspecified).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// HTTP request method (`GET`, `POST`, etc.).
    pub method: String,
    /// Request URL path (eligible for 1-click `[Allowlist This Path]`).
    pub path: String,
    /// Truncated `User-Agent` string (`<= 160` bytes).
    pub user_agent: String,
    /// Traffic classification (`visitor`, `ai_training`, `spoofed_seo`, etc.).
    pub category: String,
    /// Diagnostic reason (`missing_cookie`, `cookie_proto_mismatch`, `ai_training_policy`, `fcrdns_or_cidr_failed`).
    pub reason: String,
    /// Gateway action or final verification outcome (`challenge_silent`, `challenge_checkbox`, `passed_silent`, `passed_checkbox`, `failed_challenge`, `deny_403`, `api_403_json`).
    pub action: String,
    /// Admin-only internal probe escalation or verification failure forensic code (never exposed in visitor challenge responses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_detail: Option<String>,
    /// Internal active 64-bit challenge nonce used for `O(1)` in-place verification outcome updates (never serialized to JSON).
    #[serde(default, skip_serializing)]
    pub challenge_nonce: Option<u64>,
}

/// Input view used to push an [`InterceptRecord`] without exceeding argument count thresholds.
#[derive(Debug, Clone, Copy)]
pub struct InterceptEvent<'a> {
    /// Unix timestamp in seconds.
    pub timestamp_unix: u64,
    /// Resolved client IP string.
    pub client_ip: &'a str,
    /// Normalized virtual-host domain (`""` when unspecified).
    pub host: &'a str,
    /// HTTP method string.
    pub method: &'a str,
    /// Request URL path.
    pub path: &'a str,
    /// Raw `User-Agent` header value.
    pub user_agent: &'a str,
    /// Classification label.
    pub category: &'a str,
    /// Diagnostic trigger reason.
    pub reason: &'a str,
    /// Action taken by the gateway.
    pub action: &'a str,
    /// Optional ASN & ISO country metadata resolved from offline MMDB files.
    pub network: Option<&'a IpNetworkIdentity>,
}

/// Per-category crawler counters serialized for the Web Admin AI Crawler Microscope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerBucketCounts {
    /// Requests forwarded to origin.
    pub allowed: u64,
    /// Requests routed to WASM / Checkbox challenge.
    pub challenged: u64,
    /// Requests blocked with `HTTP 403`.
    pub denied: u64,
}

/// Passive route hit and latency summary (`0` serialization impact on user requests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTelemetryItem {
    /// Normalized route path.
    pub path: String,
    /// Total proxied request count.
    pub hits: u64,
    /// Mean upstream origin latency in milliseconds.
    pub avg_latency_ms: u64,
    /// Peak observed upstream origin latency in milliseconds.
    pub max_latency_ms: u64,
}

/// Complete telemetry snapshot served by `GET /api/metrics` and `silkgate top`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Unix timestamp (seconds) marking when cumulative counters began accruing (preserved across restarts; refreshed on manual reset).
    #[serde(default)]
    pub cumulative_since_unix: u64,
    /// Verified human pass-cookie requests forwarded to origin.
    pub human_passed_total: u64,
    /// Protocol/route-exempted requests forwarded to origin.
    pub exempt_passed_total: u64,
    /// Rolling 60-second window count of allowed/forwarded requests.
    pub recent_60s_passed: u64,
    /// Rolling 60-second window count of challenged or denied requests.
    pub recent_60s_intercepted: u64,
    /// Level 1 Silent WASM challenges served.
    pub silent_challenges_issued: u64,
    /// Level 2 Checkbox challenges served.
    pub checkbox_challenges_issued: u64,
    /// Silent challenges solved directly (`< 15 ms` zero-flash path).
    pub silent_challenges_solved: u64,
    /// Checkbox challenges solved by physical interaction.
    pub checkbox_challenges_solved: u64,
    /// Silent challenges escalated gently to Level 2 Checkbox due to probe/TLS ambiguity.
    pub challenges_escalated: u64,
    /// `Silent -> Checkbox` escalations triggered pre-challenge by cloud datacenter ASNs.
    #[serde(default)]
    pub datacenter_escalations_total: u64,
    /// `Silent -> Checkbox` escalations triggered by `[geoip]` country rules.
    #[serde(default)]
    pub country_escalations_total: u64,
    /// Challenge submissions rejected (invalid proof, expired, replay, or rate limit).
    pub challenges_rejected: u64,
    /// Pass cookies rejected due to TLS/protocol profile mismatch (cookie export defense).
    pub cookie_exports_blocked: u64,
    /// Multi-subnet proxy-pool sessions or replayed nonces blocked.
    pub replays_or_pools_blocked: u64,
    /// API requests rejected due to missing, tampered, or replayed `X-Silkgate-Sig` dynamic signatures.
    #[serde(default)]
    pub dynamic_sigs_blocked: u64,
    /// Per-session (`session_id`) route rate-limit (`HTTP 429`) triggers.
    #[serde(default)]
    pub session_rate_limited_total: u64,
    /// Upstream origin connection or `5xx` gateway errors observed passively.
    pub upstream_errors_total: u64,
    /// Non-blocking `JSONL` security event lines dropped due to full `1,024`-slot bounded queue.
    #[serde(default)]
    pub event_logs_dropped_total: u64,
    /// Breakdown across `VerifiedSeo`.
    pub verified_seo: CrawlerBucketCounts,
    /// Breakdown across `SocialPreview`.
    pub social_preview: CrawlerBucketCounts,
    /// Breakdown across `AiSearch`.
    pub ai_search: CrawlerBucketCounts,
    /// Breakdown across `AiCoding`.
    pub ai_coding: CrawlerBucketCounts,
    /// Breakdown across `AiTraining`.
    pub ai_training: CrawlerBucketCounts,
    /// Breakdown across `SpoofedSeo`.
    pub spoofed_seo: CrawlerBucketCounts,
    /// Top passively observed origin routes ordered by hit count.
    pub top_routes: Vec<RouteTelemetryItem>,
    /// Top observed Autonomous Systems ordered by intercepted (`challenged + denied`) traffic.
    #[serde(default)]
    pub top_asns: Vec<AsnTelemetryItem>,
    /// Top observed visitor ISO countries ordered by intercepted (`challenged + denied`) traffic.
    #[serde(default)]
    pub top_countries: Vec<CountryTelemetryItem>,
    /// Experimental opt-in Origin-Aware Auto-Gearbox live state.
    #[serde(default)]
    pub gearbox: GearboxTelemetrySnapshot,
    /// Trailing 24-hour (`1m`) and 7-day (`1h`) global and per-site traffic trend buckets.
    #[serde(default)]
    pub trends: TrendsSnapshot,
}

#[derive(Debug, Default)]
pub(super) struct AtomicCrawlerBucket {
    pub(super) allowed: AtomicU64,
    pub(super) challenged: AtomicU64,
    pub(super) denied: AtomicU64,
}

impl AtomicCrawlerBucket {
    pub(super) fn record(&self, action: BotAction) {
        match action {
            BotAction::Allow => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            BotAction::Challenge => {
                self.challenged.fetch_add(1, Ordering::Relaxed);
            }
            BotAction::Deny => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn store(&self, counts: CrawlerBucketCounts) {
        self.allowed.store(counts.allowed, Ordering::Relaxed);
        self.challenged.store(counts.challenged, Ordering::Relaxed);
        self.denied.store(counts.denied, Ordering::Relaxed);
    }

    pub(super) fn load(&self) -> CrawlerBucketCounts {
        CrawlerBucketCounts {
            allowed: self.allowed.load(Ordering::Relaxed),
            challenged: self.challenged.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct RouteAtomicStats {
    pub(super) hits: AtomicU64,
    pub(super) total_latency_us: AtomicU64,
    pub(super) max_latency_us: AtomicU64,
}

#[derive(Debug)]
pub(super) struct AsnAtomicStats {
    pub(super) as_org: String,
    pub(super) country: String,
    pub(super) is_datacenter: bool,
    pub(super) allowed: AtomicU64,
    pub(super) challenged: AtomicU64,
    pub(super) denied: AtomicU64,
}

impl AsnAtomicStats {
    pub(super) fn new(identity: &IpNetworkIdentity) -> Self {
        Self {
            as_org: truncate_str(&identity.as_org, 48),
            country: truncate_str(&identity.country_code, 4),
            is_datacenter: identity.is_datacenter,
            allowed: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }

    pub(super) fn record(&self, outcome: AsnTrafficOutcome) {
        match outcome {
            AsnTrafficOutcome::Allowed => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            AsnTrafficOutcome::Challenged => {
                self.challenged.fetch_add(1, Ordering::Relaxed);
            }
            AsnTrafficOutcome::Denied => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct CountryAtomicStats {
    pub(super) allowed: AtomicU64,
    pub(super) challenged: AtomicU64,
    pub(super) denied: AtomicU64,
}

impl CountryAtomicStats {
    pub(super) fn record(&self, outcome: AsnTrafficOutcome) {
        match outcome {
            AsnTrafficOutcome::Allowed => {
                self.allowed.fetch_add(1, Ordering::Relaxed);
            }
            AsnTrafficOutcome::Challenged => {
                self.challenged.fetch_add(1, Ordering::Relaxed);
            }
            AsnTrafficOutcome::Denied => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Debug, Default)]
struct RollingSecondSlot {
    epoch_sec: AtomicU64,
    passed: AtomicU64,
    intercepted: AtomicU64,
}

#[derive(Debug)]
pub(super) struct RollingWindow60s {
    slots: [RollingSecondSlot; 60],
}

impl Default for RollingWindow60s {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| RollingSecondSlot::default()),
        }
    }
}

impl RollingWindow60s {
    pub(super) fn record(&self, now_sec: u64, is_pass: bool) {
        let index = usize::try_from(now_sec % 60).unwrap_or(0);
        let Some(slot) = self.slots.get(index) else {
            return;
        };
        let previous_sec = slot.epoch_sec.load(Ordering::Relaxed);
        if previous_sec != now_sec
            && slot
                .epoch_sec
                .compare_exchange(previous_sec, now_sec, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            slot.passed.store(0, Ordering::Relaxed);
            slot.intercepted.store(0, Ordering::Relaxed);
        }
        if is_pass {
            slot.passed.fetch_add(1, Ordering::Relaxed);
        } else {
            slot.intercepted.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn sum_recent_60s(&self, now_sec: u64) -> (u64, u64) {
        let mut passed = 0_u64;
        let mut intercepted = 0_u64;
        for slot in &self.slots {
            let slot_sec = slot.epoch_sec.load(Ordering::Relaxed);
            if slot_sec > 0 && now_sec.saturating_sub(slot_sec) < 60 {
                passed = passed.saturating_add(slot.passed.load(Ordering::Relaxed));
                intercepted = intercepted.saturating_add(slot.intercepted.load(Ordering::Relaxed));
            }
        }
        (passed, intercepted)
    }
}

pub(super) fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub(super) fn truncate_str(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}
