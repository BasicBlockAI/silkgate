//! Lock-free `ArcSwap` remote crawler CIDR feed synchronizer with `ETag/304`, SSRF guards, and disk cache.

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, watch};

use super::bot_feeds_io::{fetch_single_feed, load_validated_disk_cache, persist_disk_cache};
use super::http_fetch::build_https_client;
use crate::config::{BUILTIN_OFFICIAL_BOT_FEEDS, BotsConfig, ConfigStore};
use crate::core::bot_feeds::{RemoteFeedTarget, SortedIpSet};
use crate::core::bots::VerifiedCrawlerIdentity;
use crate::core::cdn_cidrs::{
    CLOUDFLARE_IPS_V4_URL, CLOUDFLARE_IPS_V6_URL, CLOUDFLARE_OFFICIAL_CIDRS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FeedSpec {
    pub(super) name: String,
    pub(super) url: String,
    pub(super) target: RemoteFeedTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedFeedEntry {
    pub(super) name: String,
    pub(super) url: String,
    pub(super) target: RemoteFeedTarget,
    pub(super) prefixes: Vec<IpNet>,
    #[serde(default)]
    pub(super) etag: Option<String>,
    #[serde(default)]
    pub(super) last_modified: Option<String>,
    pub(super) updated_unix: u64,
}

/// Live sync health summary exposed to the Web Admin UI (`GET /api/config` & `POST /api/bots/feeds/sync`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotFeedsStatusView {
    /// Number of configured active remote feeds (built-in official + custom `[[bots.remote_feeds]]`).
    pub configured_feeds: usize,
    /// Total validated remote CIDR prefixes currently active in memory.
    pub synced_prefixes: usize,
    /// Unix timestamp (seconds) of the last completed sync attempt (`0` if never synced).
    pub last_sync_unix: u64,
    /// Last non-fatal sync or anti-poisoning validation error, if any.
    pub last_error: Option<String>,
}

#[derive(Debug)]
struct CompiledFeedTable {
    googlebot: SortedIpSet,
    bingbot: SortedIpSet,
    baiduspider: SortedIpSet,
    applebot: SortedIpSet,
    yandex_bot: SortedIpSet,
    duck_duck_bot: SortedIpSet,
    oai_search_bot: SortedIpSet,
    perplexity_bot: SortedIpSet,
    duck_assist_bot: SortedIpSet,
    cloudflare_proxy: SortedIpSet,
}

impl CompiledFeedTable {
    fn compile(entries: &[CachedFeedEntry]) -> Self {
        Self {
            googlebot: build_identity_set(VerifiedCrawlerIdentity::Googlebot, entries),
            bingbot: build_identity_set(VerifiedCrawlerIdentity::Bingbot, entries),
            baiduspider: build_identity_set(VerifiedCrawlerIdentity::Baiduspider, entries),
            applebot: build_identity_set(VerifiedCrawlerIdentity::Applebot, entries),
            yandex_bot: build_identity_set(VerifiedCrawlerIdentity::YandexBot, entries),
            duck_duck_bot: build_identity_set(VerifiedCrawlerIdentity::DuckDuckBot, entries),
            oai_search_bot: build_identity_set(VerifiedCrawlerIdentity::OaiSearchBot, entries),
            perplexity_bot: build_identity_set(VerifiedCrawlerIdentity::PerplexityBot, entries),
            duck_assist_bot: build_identity_set(VerifiedCrawlerIdentity::DuckAssistBot, entries),
            cloudflare_proxy: build_cloudflare_proxy_set(entries),
        }
    }

    const fn set_for(&self, identity: VerifiedCrawlerIdentity) -> &SortedIpSet {
        match identity {
            VerifiedCrawlerIdentity::Googlebot => &self.googlebot,
            VerifiedCrawlerIdentity::Bingbot => &self.bingbot,
            VerifiedCrawlerIdentity::Baiduspider => &self.baiduspider,
            VerifiedCrawlerIdentity::Applebot => &self.applebot,
            VerifiedCrawlerIdentity::YandexBot => &self.yandex_bot,
            VerifiedCrawlerIdentity::DuckDuckBot => &self.duck_duck_bot,
            VerifiedCrawlerIdentity::OaiSearchBot => &self.oai_search_bot,
            VerifiedCrawlerIdentity::PerplexityBot => &self.perplexity_bot,
            VerifiedCrawlerIdentity::DuckAssistBot => &self.duck_assist_bot,
        }
    }
}

fn build_identity_set(
    identity: VerifiedCrawlerIdentity,
    entries: &[CachedFeedEntry],
) -> SortedIpSet {
    let mut nets: Vec<IpNet> = identity
        .builtin_official_cidrs()
        .iter()
        .filter_map(|raw| IpNet::from_str(raw).ok())
        .collect();
    for entry in entries {
        if entry.target.matches_identity(identity) {
            nets.extend(entry.prefixes.iter().copied());
        }
    }
    SortedIpSet::from_nets(nets)
}

fn build_cloudflare_proxy_set(entries: &[CachedFeedEntry]) -> SortedIpSet {
    let mut nets: Vec<IpNet> = CLOUDFLARE_OFFICIAL_CIDRS
        .iter()
        .filter_map(|raw| IpNet::from_str(raw).ok())
        .collect();
    for entry in entries {
        if entry.target == RemoteFeedTarget::CloudflareProxy {
            nets.extend(entry.prefixes.iter().copied());
        }
    }
    SortedIpSet::from_nets(nets)
}

#[derive(Debug)]
struct ActiveFeedSpecState {
    generation: u64,
    specs: Vec<FeedSpec>,
    cache_file: std::path::PathBuf,
}

/// Wait-free hot-path crawler CIDR verifier paired with an async background feed synchronizer.
#[derive(Debug)]
pub struct BotFeedManager {
    table: ArcSwap<CompiledFeedTable>,
    status: ArcSwap<BotFeedsStatusView>,
    cache_entries: Mutex<HashMap<String, CachedFeedEntry>>,
    spec_state: Mutex<ActiveFeedSpecState>,
    sync_gate: AsyncMutex<()>,
}

impl Default for BotFeedManager {
    fn default() -> Self {
        Self::empty()
    }
}

impl BotFeedManager {
    /// Constructs a baseline manager containing compiled built-in official crawler CIDRs (`0` I/O).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            table: ArcSwap::from_pointee(CompiledFeedTable::compile(&[])),
            status: ArcSwap::from_pointee(BotFeedsStatusView::default()),
            cache_entries: Mutex::new(HashMap::new()),
            spec_state: Mutex::new(ActiveFeedSpecState {
                generation: 0,
                specs: Vec::new(),
                cache_file: std::path::PathBuf::new(),
            }),
            sync_gate: AsyncMutex::new(()),
        }
    }

    /// Initializes from `BotsConfig`, loading any validated local disk cache immediately in `< 1 ms`.
    #[must_use]
    pub fn from_config(bots: &BotsConfig) -> Self {
        Self::from_config_with_cdn(bots, false)
    }

    /// Initializes from `BotsConfig` and `trust_cloudflare_ips`, loading any validated local disk cache immediately.
    #[must_use]
    pub fn from_config_with_cdn(bots: &BotsConfig, trust_cloudflare_ips: bool) -> Self {
        let specs = collect_active_specs(bots, trust_cloudflare_ips);
        let disk_entries = load_validated_disk_cache(&bots.feeds_cache_file);
        let mut entry_map = HashMap::new();
        for entry in disk_entries {
            entry_map.insert(entry.url.clone(), entry);
        }

        let active_entries = filter_entries_for_specs(&specs, &entry_map);
        let synced_prefixes = active_entries.iter().map(|item| item.prefixes.len()).sum();
        let last_sync_unix = active_entries
            .iter()
            .map(|item| item.updated_unix)
            .max()
            .unwrap_or(0);

        Self {
            table: ArcSwap::from_pointee(CompiledFeedTable::compile(&active_entries)),
            status: ArcSwap::from_pointee(BotFeedsStatusView {
                configured_feeds: specs.len(),
                synced_prefixes,
                last_sync_unix,
                last_error: None,
            }),
            cache_entries: Mutex::new(entry_map),
            spec_state: Mutex::new(ActiveFeedSpecState {
                generation: 0,
                specs,
                cache_file: bots.feeds_cache_file.clone(),
            }),
            sync_gate: AsyncMutex::new(()),
        }
    }

    /// Immediately rebuilds the active `SortedIpSet` table from cached entries matching `bots` (`0` network I/O),
    /// bumping the configuration generation so no in-flight `sync_now` can republish a removed feed source.
    pub fn reconcile_configured_specs(&self, bots: &BotsConfig) {
        self.reconcile_configured_specs_with_cdn(bots, false);
    }

    /// Immediately rebuilds the active `SortedIpSet` table from cached entries matching `bots` and `trust_cloudflare_ips`.
    pub fn reconcile_configured_specs_with_cdn(
        &self,
        bots: &BotsConfig,
        trust_cloudflare_ips: bool,
    ) {
        let specs = collect_active_specs(bots, trust_cloudflare_ips);
        let mut state = self
            .spec_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = state.generation.wrapping_add(1);
        state.specs.clone_from(&specs);
        state.cache_file.clone_from(&bots.feeds_cache_file);

        let entry_map = self
            .cache_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_entries = filter_entries_for_specs(&specs, &entry_map);
        drop(entry_map);
        let synced_prefixes = active_entries.iter().map(|item| item.prefixes.len()).sum();
        let prev_status = self.status.load_full();
        self.table
            .store(Arc::new(CompiledFeedTable::compile(&active_entries)));
        self.status.store(Arc::new(BotFeedsStatusView {
            configured_feeds: specs.len(),
            synced_prefixes,
            last_sync_unix: prev_status.last_sync_unix,
            last_error: prev_status.last_error.clone(),
        }));
    }

    /// Hot-path `O(log N)` (`~15 ns`) verification against built-in, synced remote, and static custom CIDRs.
    #[must_use]
    pub fn matches_verified_identity(
        &self,
        identity: VerifiedCrawlerIdentity,
        client_ip: IpAddr,
        custom_static_cidrs: &[IpNet],
    ) -> bool {
        if self.table.load().set_for(identity).contains(client_ip) {
            return true;
        }
        let canonical = match client_ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        custom_static_cidrs
            .iter()
            .any(|net| net.contains(&canonical))
    }

    /// Hot-path `O(log N)` (`~12 ns`) check against built-in + remotely synced Cloudflare origin-pull CIDRs.
    #[must_use]
    pub fn matches_cloudflare_proxy(&self, peer_ip: IpAddr) -> bool {
        !peer_ip.is_loopback() && self.table.load().cloudflare_proxy.contains(peer_ip)
    }

    /// Returns the current feed synchronization status snapshot.
    #[must_use]
    pub fn status_view(&self, bots: &BotsConfig) -> BotFeedsStatusView {
        self.status_view_with_cdn(bots, false)
    }

    /// Returns the current feed synchronization status snapshot accounting for `trust_cloudflare_ips`.
    #[must_use]
    pub fn status_view_with_cdn(
        &self,
        bots: &BotsConfig,
        trust_cloudflare_ips: bool,
    ) -> BotFeedsStatusView {
        let mut current = (*self.status.load_full()).clone();
        current.configured_feeds = collect_active_specs(bots, trust_cloudflare_ips).len();
        current
    }

    /// Refreshes all active remote feeds over HTTPS (`ETag/304` aware) from the authoritative
    /// reconciled specifications and atomically swaps the `SortedIpSet` table.
    pub async fn sync_now(&self) -> BotFeedsStatusView {
        let _sync_guard = self.sync_gate.lock().await;
        let (start_generation, specs, cache_file) = {
            let state = self
                .spec_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                state.generation,
                state.specs.clone(),
                state.cache_file.clone(),
            )
        };
        let now_unix = current_unix_secs();
        if specs.is_empty() {
            let state = self
                .spec_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.generation != start_generation {
                return (*self.status.load_full()).clone();
            }
            self.table.store(Arc::new(CompiledFeedTable::compile(&[])));
            persist_disk_cache(&cache_file, &[]);
            let empty_status = BotFeedsStatusView {
                configured_feeds: 0,
                synced_prefixes: 0,
                last_sync_unix: now_unix,
                last_error: None,
            };
            self.status.store(Arc::new(empty_status.clone()));
            return empty_status;
        }

        let previous_map = {
            self.cache_entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        let client = build_https_client();
        let mut fetched_updates: Vec<(String, CachedFeedEntry)> = Vec::with_capacity(specs.len());
        let mut last_error: Option<String> = None;

        for spec in &specs {
            let previous = previous_map.get(&spec.url);
            match fetch_single_feed(&client, spec, previous, now_unix).await {
                Ok(entry) => {
                    fetched_updates.push((spec.url.clone(), entry));
                }
                Err(err) => {
                    last_error = Some(format!("{}: {err}", spec.name));
                }
            }
        }

        let (active_entries, effective_count, effective_cache_file) = {
            let state = self
                .spec_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut cache_guard = self
                .cache_entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (url, entry) in fetched_updates {
                cache_guard.insert(url, entry);
            }
            let effective_specs = &state.specs;
            let target_cache_file = if state.generation == start_generation {
                cache_file
            } else {
                state.cache_file.clone()
            };
            let entries = filter_entries_for_specs(effective_specs, &cache_guard);
            let count = effective_specs.len();
            let synced_prefixes = entries.iter().map(|item| item.prefixes.len()).sum();
            self.table
                .store(Arc::new(CompiledFeedTable::compile(&entries)));
            let next_status = BotFeedsStatusView {
                configured_feeds: count,
                synced_prefixes,
                last_sync_unix: now_unix,
                last_error: last_error.clone(),
            };
            self.status.store(Arc::new(next_status));
            (entries, count, target_cache_file)
        };

        persist_disk_cache(&effective_cache_file, &active_entries);
        let synced_prefixes = active_entries.iter().map(|item| item.prefixes.len()).sum();
        BotFeedsStatusView {
            configured_feeds: effective_count,
            synced_prefixes,
            last_sync_unix: now_unix,
            last_error,
        }
    }
}

/// Spawns a non-blocking periodic background task refreshing remote crawler feeds until `shutdown_rx` fires.
pub fn spawn_bot_feed_sync_loop(
    store: Arc<ConfigStore>,
    manager: Arc<BotFeedManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_attempt_unix = 0_u64;
        let mut last_specs: Vec<FeedSpec> = Vec::new();
        loop {
            {
                let config = store.load();
                let current_specs =
                    collect_active_specs(&config.bots, config.server.trust_cloudflare_ips);
                let now_unix = current_unix_secs();
                let refresh_due = now_unix.saturating_sub(last_attempt_unix)
                    >= u64::from(config.bots.feed_refresh_secs);
                let specs_changed = current_specs != last_specs;
                if specs_changed {
                    manager.reconcile_configured_specs_with_cdn(
                        &config.bots,
                        config.server.trust_cloudflare_ips,
                    );
                    last_specs.clone_from(&current_specs);
                }

                if (!current_specs.is_empty() && (specs_changed || refresh_due))
                    || (current_specs.is_empty() && specs_changed)
                {
                    drop(config);
                    let _ = manager.sync_now().await;
                    let latest_cfg = store.load();
                    let latest_specs = collect_active_specs(
                        &latest_cfg.bots,
                        latest_cfg.server.trust_cloudflare_ips,
                    );
                    if latest_specs != last_specs {
                        manager.reconcile_configured_specs_with_cdn(
                            &latest_cfg.bots,
                            latest_cfg.server.trust_cloudflare_ips,
                        );
                        last_specs = latest_specs;
                    }
                    last_attempt_unix = now_unix;
                }
            }

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    })
}

fn collect_active_specs(bots: &BotsConfig, trust_cloudflare_ips: bool) -> Vec<FeedSpec> {
    let mut specs = Vec::new();
    if bots.auto_sync_official_feeds {
        for &(name, url, target) in BUILTIN_OFFICIAL_BOT_FEEDS {
            specs.push(FeedSpec {
                name: name.to_owned(),
                url: url.to_owned(),
                target,
            });
        }
        if trust_cloudflare_ips {
            specs.push(FeedSpec {
                name: String::from("cloudflare-ips-v4"),
                url: String::from(CLOUDFLARE_IPS_V4_URL),
                target: RemoteFeedTarget::CloudflareProxy,
            });
            specs.push(FeedSpec {
                name: String::from("cloudflare-ips-v6"),
                url: String::from(CLOUDFLARE_IPS_V6_URL),
                target: RemoteFeedTarget::CloudflareProxy,
            });
        }
    }
    for custom in &bots.remote_feeds {
        specs.push(FeedSpec {
            name: custom.name.clone(),
            url: custom.url.clone(),
            target: custom.target,
        });
    }
    specs
}

fn filter_entries_for_specs(
    specs: &[FeedSpec],
    entry_map: &HashMap<String, CachedFeedEntry>,
) -> Vec<CachedFeedEntry> {
    let mut out = Vec::new();
    for spec in specs {
        if let Some(found) = entry_map.get(&spec.url) {
            let mut adjusted = found.clone();
            adjusted.name.clone_from(&spec.name);
            adjusted.target = spec.target;
            out.push(adjusted);
        }
    }
    out
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
