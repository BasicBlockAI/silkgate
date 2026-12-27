//! Five-category crawler disposition types (`[bots]`) and remote CIDR feed definitions.

use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use silkgate_proto::BotAction;

use super::bot_feeds::RemoteFeedTarget;

/// Built-in official search and AI-search crawler JSON CIDR feeds synced when `bots.auto_sync_official_feeds = true`.
pub const BUILTIN_OFFICIAL_BOT_FEEDS: &[(&str, &str, RemoteFeedTarget)] = &[
    (
        "googlebot-common",
        "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
        RemoteFeedTarget::Googlebot,
    ),
    (
        "googlebot-special",
        "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
        RemoteFeedTarget::Googlebot,
    ),
    (
        "bingbot",
        "https://www.bing.com/toolbox/bingbot.json",
        RemoteFeedTarget::Bingbot,
    ),
    (
        "applebot",
        "https://search.developer.apple.com/applebot.json",
        RemoteFeedTarget::Applebot,
    ),
    (
        "duckduckbot",
        "https://duckduckgo.com/duckduckbot.json",
        RemoteFeedTarget::DuckDuckBot,
    ),
    (
        "openai-searchbot",
        "https://openai.com/searchbot.json",
        RemoteFeedTarget::OaiSearchBot,
    ),
    (
        "perplexitybot",
        "https://www.perplexity.ai/perplexitybot.json",
        RemoteFeedTarget::PerplexityBot,
    ),
];

/// Custom remote crawler CIDR feed entry (`[[bots.remote_feeds]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBotFeedConfig {
    /// Unique descriptive feed name (e.g., `"partner-crawler"`).
    pub name: String,
    /// `https://` feed URL (or `http://127.0.0.1` / `http://[::1]` local mirror) serving JSON or text CIDRs.
    pub url: String,
    /// Scoped crawler identity authenticated by prefixes fetched from `url`.
    #[serde(default)]
    pub target: RemoteFeedTarget,
}

/// Serde-friendly policy disposition for classified crawlers (`"allow" | "challenge" | "deny"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BotPolicyAction {
    /// Forward request directly to upstream origin.
    Allow,
    /// Serve browser WASM / Checkbox challenge.
    Challenge,
    /// Reject request with `HTTP 403 Forbidden`.
    Deny,
}

impl BotPolicyAction {
    /// Canonical TOML string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Challenge => "challenge",
            Self::Deny => "deny",
        }
    }
}

impl From<BotPolicyAction> for BotAction {
    fn from(value: BotPolicyAction) -> Self {
        match value {
            BotPolicyAction::Allow => Self::Allow,
            BotPolicyAction::Challenge => Self::Challenge,
            BotPolicyAction::Deny => Self::Deny,
        }
    }
}

impl From<BotAction> for BotPolicyAction {
    fn from(value: BotAction) -> Self {
        match value {
            BotAction::Allow => Self::Allow,
            BotAction::Challenge => Self::Challenge,
            BotAction::Deny => Self::Deny,
        }
    }
}

/// Five-category crawler classification, identity verification, and disposition rules (`[bots]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotsConfig {
    /// Official `FCrDNS`-verified search engines (`Googlebot`, `Bingbot`, `Baiduspider`, `Applebot`).
    #[serde(default = "default_allow_bot")]
    pub seo_engines: BotPolicyAction,
    /// Social `OpenGraph` link previewers (`Slack`, `Telegram`, `Twitterbot`, `WeChat`, `Feishu`).
    #[serde(default = "default_allow_bot")]
    pub social_previews: BotPolicyAction,
    /// Per-subnet requests-per-minute cap applied to `social_previews` when allowed.
    #[serde(default = "default_social_preview_rpm")]
    pub social_preview_rpm: u32,
    /// Verified referral AI search assistants (`OAI-SearchBot`, `PerplexityBot`, `DuckAssistBot`).
    ///
    /// Requires `FCrDNS` or `verified_bot_cidrs` proof; unverified IPs spoofing these UAs follow `spoofed_bots`.
    #[serde(default = "default_allow_bot")]
    pub ai_search: BotPolicyAction,
    /// Developer IDE & interactive reader fetches (`Cursor`, `Claude-User`, `ChatGPT-User`).
    ///
    /// Defaults to `"challenge"` so spoofed `User-Agent: Cursor/...` scripts cannot bypass protection.
    #[serde(default = "default_challenge_bot")]
    pub ai_coding: BotPolicyAction,
    /// Per-subnet requests-per-minute cap when an operator explicitly sets `ai_coding = "allow"`.
    #[serde(default = "default_ai_coding_rpm")]
    pub ai_coding_rpm: u32,
    /// Bulk corpus training crawlers (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `PetalBot`).
    #[serde(default = "default_deny_bot")]
    pub ai_training: BotPolicyAction,
    /// Requests spoofing an official SEO or AI Search `User-Agent` while failing `FCrDNS` / CIDR verification.
    #[serde(default = "default_deny_bot")]
    pub spoofed_bots: BotPolicyAction,
    /// Additional operator-trusted crawler CIDRs permitted to authenticate `ai_search` / `ai_coding` identities.
    #[serde(default)]
    pub verified_bot_cidrs: Vec<IpNet>,
    /// Automatically sync built-in official search and AI crawler CIDR feeds in the background.
    #[serde(default)]
    pub auto_sync_official_feeds: bool,
    /// Automatically emit `Content-Signal: search=..., ai-input=..., ai-train=...` response headers derived from `[bots]`.
    #[serde(default)]
    pub emit_content_signals: bool,
    /// Background remote feed refresh interval in seconds (`300..=604_800`, default `43_200` = 12 hours).
    #[serde(default = "default_feed_refresh_secs")]
    pub feed_refresh_secs: u32,
    /// Local disk cache preserving last-known-good remote feed prefixes across offline restarts.
    #[serde(default = "default_feeds_cache_file")]
    pub feeds_cache_file: PathBuf,
    /// Optional custom remote CIDR feeds (`[[bots.remote_feeds]]`).
    #[serde(default)]
    pub remote_feeds: Vec<RemoteBotFeedConfig>,
}

impl Default for BotsConfig {
    fn default() -> Self {
        Self {
            seo_engines: BotPolicyAction::Allow,
            social_previews: BotPolicyAction::Allow,
            social_preview_rpm: default_social_preview_rpm(),
            ai_search: BotPolicyAction::Allow,
            ai_coding: BotPolicyAction::Challenge,
            ai_coding_rpm: default_ai_coding_rpm(),
            ai_training: BotPolicyAction::Deny,
            spoofed_bots: BotPolicyAction::Deny,
            verified_bot_cidrs: Vec::new(),
            auto_sync_official_feeds: false,
            emit_content_signals: false,
            feed_refresh_secs: default_feed_refresh_secs(),
            feeds_cache_file: default_feeds_cache_file(),
            remote_feeds: Vec::new(),
        }
    }
}

const fn default_allow_bot() -> BotPolicyAction {
    BotPolicyAction::Allow
}

const fn default_challenge_bot() -> BotPolicyAction {
    BotPolicyAction::Challenge
}

const fn default_deny_bot() -> BotPolicyAction {
    BotPolicyAction::Deny
}

const fn default_social_preview_rpm() -> u32 {
    12
}

const fn default_ai_coding_rpm() -> u32 {
    10
}

const fn default_feed_refresh_secs() -> u32 {
    43_200
}

fn default_feeds_cache_file() -> PathBuf {
    PathBuf::from("./data/bot-feeds-cache.json")
}
