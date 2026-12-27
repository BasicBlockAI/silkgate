//! Re-exports pure five-category crawler policy (`[bots]`) and remote CIDR feed types from [`crate::core::bot_policy`].

pub use crate::core::bot_policy::{
    BUILTIN_OFFICIAL_BOT_FEEDS, BotPolicyAction, BotsConfig, RemoteBotFeedConfig,
};
