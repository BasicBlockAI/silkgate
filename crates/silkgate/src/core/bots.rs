//! Five-category crawler classifier, CIDR/DNS identity checks, and `FCrDNS` proof verifier.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use silkgate_proto::BotAction;

use super::bot_policy::BotsConfig;
use super::challenge::SubnetRateLimiter;
use super::cookie::CanonicalSubnet;
pub(crate) use super::exemptions::path_targets_dynamic_script;
pub use super::exemptions::{
    ProtocolExemptionRequest, canonicalize_policy_path, has_exempt_static_extension,
    is_dynamic_mime_for_static_asset, is_rfc_protocol_handshake,
};

/// Maximum reverse `PTR` answers evaluated per IP during `FCrDNS` verification.
///
/// Legitimate search-engine egress IPs publish 1 (at most 2) `PTR` records; capping evaluation at 8
/// prevents malicious DNS servers from amplifying forward `A`/`AAAA` queries with hundreds of spoofed records.
pub const MAX_FCRDNS_PTR_CANDIDATES: usize = 8;

/// Official search and AI-search crawlers verified via Forward-Confirmed Reverse DNS (`FCrDNS`) or official CIDRs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedCrawlerIdentity {
    /// Google Web Search (`Googlebot`, `Google-InspectionTool`).
    Googlebot,
    /// Microsoft Bing (`bingbot`, `adidxbot`).
    Bingbot,
    /// Baidu (`Baiduspider`).
    Baiduspider,
    /// Apple (`Applebot`).
    Applebot,
    /// Yandex (`YandexBot`).
    YandexBot,
    /// `DuckDuckGo` (`DuckDuckBot`).
    DuckDuckBot,
    /// `OpenAI` Search (`OAI-SearchBot`).
    OaiSearchBot,
    /// `Perplexity` Search (`PerplexityBot`).
    PerplexityBot,
    /// `DuckDuckGo` AI Assist (`DuckAssistBot`).
    DuckAssistBot,
}

/// Alias preserved for SEO `FCrDNS` callers.
pub type SeoEngine = VerifiedCrawlerIdentity;

impl VerifiedCrawlerIdentity {
    /// Returns `true` when this identity belongs to the Referral AI Search category rather than traditional SEO.
    #[must_use]
    pub const fn is_ai_search(self) -> bool {
        matches!(
            self,
            Self::OaiSearchBot | Self::PerplexityBot | Self::DuckAssistBot
        )
    }

    /// Official authoritative reverse-DNS domain suffixes (each starts with `.` to enforce label boundaries).
    #[must_use]
    pub const fn allowed_ptr_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Googlebot => &[".googlebot.com", ".google.com", ".googleusercontent.com"],
            Self::Bingbot => &[".search.msn.com"],
            Self::Baiduspider => &[".baidu.com", ".baidu.jp"],
            Self::Applebot => &[".applebot.apple.com"],
            Self::YandexBot => &[".yandex.com", ".yandex.ru", ".yandex.net"],
            Self::DuckDuckBot | Self::DuckAssistBot => &[".duckduckgo.com"],
            Self::OaiSearchBot => &[".openai.com", ".chatgpt.com"],
            Self::PerplexityBot => &[".perplexity.ai"],
        }
    }

    /// Built-in published official CIDR blocks for crawlers whose cloud egress IPs may omit reverse `PTR` records.
    #[must_use]
    pub const fn builtin_official_cidrs(self) -> &'static [&'static str] {
        match self {
            Self::OaiSearchBot => &[
                "20.42.10.176/28",
                "40.84.180.224/28",
                "51.8.102.0/24",
                "51.8.155.112/28",
                "52.190.190.16/28",
                "135.234.64.0/24",
                "172.182.202.0/25",
                "172.182.204.0/24",
                "172.182.207.0/25",
                "172.182.214.0/24",
                "172.182.215.0/24",
            ],
            Self::DuckDuckBot | Self::DuckAssistBot => {
                &["20.191.45.212/32", "40.88.21.235/32", "52.142.26.175/32"]
            }
            _ => &[],
        }
    }

    /// Returns `true` if `client_ip` matches built-in official CIDRs or operator `verified_bot_cidrs`.
    #[must_use]
    pub fn matches_known_cidr(self, client_ip: IpAddr, custom_cidrs: &[IpNet]) -> bool {
        let ip = canonicalize_ip(client_ip);
        if custom_cidrs.iter().any(|network| network.contains(&ip)) {
            return true;
        }
        self.builtin_official_cidrs()
            .iter()
            .filter_map(|raw| IpNet::from_str(raw).ok())
            .any(|network| network.contains(&ip))
    }

    /// Returns `true` when `ptr_hostname` (ignoring trailing DNS root dot and ASCII case) ends with an
    /// authoritative reverse-DNS suffix for this crawler identity.
    #[must_use]
    pub fn matches_ptr_hostname_suffix(self, ptr_hostname: &str) -> bool {
        let normalized = ptr_hostname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        self.allowed_ptr_suffixes()
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
    }

    /// Pure deterministic `FCrDNS` verification for a single `PTR` record.
    #[must_use]
    pub fn verify_fcrdns_proof(
        self,
        client_ip: IpAddr,
        ptr_hostname: &str,
        forward_ips: &[IpAddr],
    ) -> bool {
        if !self.matches_ptr_hostname_suffix(ptr_hostname) {
            return false;
        }
        let canonical_target = canonicalize_ip(client_ip);
        forward_ips
            .iter()
            .any(|&resolved| canonicalize_ip(resolved) == canonical_target)
    }

    /// Evaluates a multi-record `PTR` response set (capped at [`MAX_FCRDNS_PTR_CANDIDATES`]).
    #[must_use]
    pub fn verify_multi_ptr_records(
        self,
        client_ip: IpAddr,
        records: &[(&str, &[IpAddr])],
    ) -> bool {
        records
            .iter()
            .take(MAX_FCRDNS_PTR_CANDIDATES)
            .any(|&(ptr_host, forward_ips)| {
                self.verify_fcrdns_proof(client_ip, ptr_host, forward_ips)
            })
    }
}

const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Telemetry & policy bucket assigned to classified machine/crawler traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerKind {
    /// Official search engine verified via `FCrDNS`.
    VerifiedSeo,
    /// Social `OpenGraph` link-card previewer (rate-capped).
    SocialPreview,
    /// Verified referral AI search engine citing web sources.
    AiSearch,
    /// Developer IDE or interactive AI reader fetch.
    AiCoding,
    /// Bulk LLM training corpus scraper.
    AiTraining,
    /// Request spoofing an official SEO or AI Search `User-Agent` while failing `FCrDNS`/CIDR verification.
    SpoofedSeo,
}

impl CrawlerKind {
    /// Stable Prometheus & JSON label identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedSeo => "verified_seo",
            Self::SocialPreview => "social_preview",
            Self::AiSearch => "ai_search",
            Self::AiCoding => "ai_coding",
            Self::AiTraining => "ai_training",
            Self::SpoofedSeo => "spoofed_seo",
        }
    }
}

/// First-stage synchronous `User-Agent` classification prior to optional async `FCrDNS` lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialBotClassification {
    /// Claims an official SEO or AI Search `User-Agent`; caller must verify CIDR / `FCrDNS` before allowing!
    PendingIdentityVerification(VerifiedCrawlerIdentity),
    /// Immediately classified with resolved policy action (never grants unlimited unverified bypass).
    Immediate {
        /// Crawler telemetry category.
        kind: CrawlerKind,
        /// Matched crawler signature label (e.g. `"GPTBot"`, `"Cursor"`, `"Slackbot"`).
        bot_name: &'static str,
        /// Configured disposition (`Allow`, `Challenge`, or `Deny`).
        action: BotAction,
    },
    /// Does not match a known machine crawler signature; proceed through standard visitor gate.
    RegularVisitor,
}

/// Classifies `user_agent` against the 5 crawler categories without EVER trusting unverified UA strings for unlimited bypass.
pub fn classify_user_agent(
    user_agent: &str,
    bots_config: &BotsConfig,
    client_subnet: CanonicalSubnet,
    now_unix: u64,
    unverified_bot_limiter: &SubnetRateLimiter,
) -> InitialBotClassification {
    if user_agent.trim().is_empty() {
        return InitialBotClassification::RegularVisitor;
    }
    let ua_lower = user_agent.to_ascii_lowercase();

    if let Some(identity) = match_verified_crawler_candidate(&ua_lower) {
        return InitialBotClassification::PendingIdentityVerification(identity);
    }

    if let Some(bot_name) = match_signature(&ua_lower, AI_TRAINING_SIGNATURES) {
        return InitialBotClassification::Immediate {
            kind: CrawlerKind::AiTraining,
            bot_name,
            action: BotAction::from(bots_config.ai_training),
        };
    }

    if let Some(bot_name) = match_signature(&ua_lower, AI_CODING_SIGNATURES) {
        let mut action = BotAction::from(bots_config.ai_coding);
        if action == BotAction::Allow
            && !unverified_bot_limiter.check_and_increment_scoped(
                1,
                client_subnet,
                now_unix,
                bots_config.ai_coding_rpm,
            )
        {
            action = BotAction::Challenge;
        }
        return InitialBotClassification::Immediate {
            kind: CrawlerKind::AiCoding,
            bot_name,
            action,
        };
    }

    if let Some(bot_name) = match_signature(&ua_lower, SOCIAL_PREVIEW_SIGNATURES) {
        let mut action = BotAction::from(bots_config.social_previews);
        if action == BotAction::Allow
            && !unverified_bot_limiter.check_and_increment_scoped(
                2,
                client_subnet,
                now_unix,
                bots_config.social_preview_rpm,
            )
        {
            action = BotAction::Challenge;
        }
        return InitialBotClassification::Immediate {
            kind: CrawlerKind::SocialPreview,
            bot_name,
            action,
        };
    }

    InitialBotClassification::RegularVisitor
}

/// Returns `true` when `[bots] ai_training = "deny"` and `user_agent` matches a known bulk
/// AI-training corpus scraper signature (`0` DNS or network I/O).
#[must_use]
pub fn is_denied_ai_training_user_agent(user_agent: &str, bots_config: &BotsConfig) -> bool {
    if BotAction::from(bots_config.ai_training) != BotAction::Deny || user_agent.trim().is_empty() {
        return false;
    }
    let ua_lower = user_agent.to_ascii_lowercase();
    match_verified_crawler_candidate(&ua_lower).is_none()
        && match_signature(&ua_lower, AI_TRAINING_SIGNATURES).is_some()
}

/// Resolves final `(CrawlerKind, BotAction)` after `FCrDNS` or official CIDR verification completes.
#[must_use]
pub fn resolve_verified_crawler_disposition(
    identity: VerifiedCrawlerIdentity,
    verified: bool,
    bots_config: &BotsConfig,
) -> (CrawlerKind, BotAction) {
    if !verified {
        return (
            CrawlerKind::SpoofedSeo,
            BotAction::from(bots_config.spoofed_bots),
        );
    }
    if identity.is_ai_search() {
        (
            CrawlerKind::AiSearch,
            BotAction::from(bots_config.ai_search),
        )
    } else {
        (
            CrawlerKind::VerifiedSeo,
            BotAction::from(bots_config.seo_engines),
        )
    }
}

fn match_verified_crawler_candidate(ua_lower: &str) -> Option<VerifiedCrawlerIdentity> {
    if (ua_lower.contains("googlebot")
        || ua_lower.contains("google-inspectiontool")
        || ua_lower.contains("storebot-google"))
        && !ua_lower.contains("google-extended")
    {
        return Some(VerifiedCrawlerIdentity::Googlebot);
    }
    if ua_lower.contains("bingbot") || ua_lower.contains("adidxbot") {
        return Some(VerifiedCrawlerIdentity::Bingbot);
    }
    if ua_lower.contains("baiduspider") {
        return Some(VerifiedCrawlerIdentity::Baiduspider);
    }
    if ua_lower.contains("applebot") && !ua_lower.contains("applebot-extended") {
        return Some(VerifiedCrawlerIdentity::Applebot);
    }
    if ua_lower.contains("yandexbot") {
        return Some(VerifiedCrawlerIdentity::YandexBot);
    }
    if ua_lower.contains("duckduckbot") {
        return Some(VerifiedCrawlerIdentity::DuckDuckBot);
    }
    if ua_lower.contains("oai-searchbot") {
        return Some(VerifiedCrawlerIdentity::OaiSearchBot);
    }
    if ua_lower.contains("perplexitybot") {
        return Some(VerifiedCrawlerIdentity::PerplexityBot);
    }
    if ua_lower.contains("duckassistbot") {
        return Some(VerifiedCrawlerIdentity::DuckAssistBot);
    }
    None
}

fn match_signature(
    ua_lower: &str,
    table: &'static [(&'static str, &'static str)],
) -> Option<&'static str> {
    for &(needle, canonical) in table {
        if ua_lower.contains(needle) {
            return Some(canonical);
        }
    }
    None
}

const AI_TRAINING_SIGNATURES: &[(&str, &str)] = &[
    ("gptbot", "GPTBot"),
    ("claudebot", "ClaudeBot"),
    ("anthropic-ai", "anthropic-ai"),
    ("bytespider", "Bytespider"),
    ("ccbot", "CCBot"),
    ("google-extended", "Google-Extended"),
    ("applebot-extended", "Applebot-Extended"),
    ("meta-externalagent", "Meta-ExternalAgent"),
    ("petalbot", "PetalBot"),
    ("amazonbot", "Amazonbot"),
    ("diffbot", "Diffbot"),
    ("omgili", "Omgilibot"),
    ("cohere-training", "Cohere-Training"),
    ("scrapy", "Scrapy"),
];

const AI_CODING_SIGNATURES: &[(&str, &str)] = &[
    ("cursor/", "Cursor"),
    ("claude-user", "Claude-User"),
    ("claude-web", "Claude-Web"),
    ("chatgpt-user", "ChatGPT-User"),
    ("perplexity-user", "Perplexity-User"),
    ("mistralai-user", "MistralAI-User"),
    ("youbot", "YouBot"),
];

const SOCIAL_PREVIEW_SIGNATURES: &[(&str, &str)] = &[
    ("slackbot-linkexpanding", "Slackbot"),
    ("telegrambot", "TelegramBot"),
    ("twitterbot", "Twitterbot"),
    ("discordbot", "Discordbot"),
    ("whatsapp", "WhatsApp"),
    ("micromessenger", "WeChat"),
    ("larkurlpreview", "Feishu"),
    ("feishu", "Feishu"),
    ("facebookexternalhit", "FacebookPreview"),
    ("linkedinbot", "LinkedInBot"),
];
