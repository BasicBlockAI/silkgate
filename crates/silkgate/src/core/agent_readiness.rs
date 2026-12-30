//! Deterministic RFC 9309 `/robots.txt` & `/llms.txt` discovery analyzer and zero-allocation
//! `Content-Signal` HTTP header formatter (`0` network imports, `0` LLM/heuristic dependencies).

use serde::{Deserialize, Serialize};

use super::bot_policy::{BotPolicyAction, BotsConfig};
use super::exemptions::{canonicalize_policy_path, has_exempt_static_extension};
use super::route_policy::{
    RouteGateLevel, RouteRule, host_pattern_matches, normalize_request_host,
};

/// Maximum `Sitemap:` paths extracted from `/robots.txt`.
const MAX_DISCOVERED_SITEMAPS: usize = 16;

/// Maximum `.md` / `.txt` companion document paths extracted from `/llms.txt`.
const MAX_DISCOVERED_COMPANION_DOCS: usize = 12;

/// Crawlers category key compared between `/robots.txt` and `[bots]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotCategoryField {
    /// Traditional search engines (`[bots].seo_engines`).
    SeoEngines,
    /// Referral AI search & grounding (`[bots].ai_search`).
    AiSearch,
    /// Interactive AI readers & coding assistants (`[bots].ai_coding`).
    AiCoding,
    /// Bulk AI training corpus crawlers (`[bots].ai_training`).
    AiTraining,
}

/// Detected policy mismatch between origin `/robots.txt` directives and gateway `[bots]` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotPolicyConflict {
    /// Target `[bots]` field identifier.
    pub field: BotCategoryField,
    /// Currently active gateway disposition.
    pub gateway_action: BotPolicyAction,
    /// Explicit root `/` disposition declared in origin `/robots.txt`.
    pub robots_action: BotPolicyAction,
    /// Human-readable directive source in `/robots.txt` (e.g. `"User-agent: OAI-SearchBot"`).
    pub source_hint: String,
}

/// Raw probe payload fetched on-demand by the control-plane origin scanner.
#[derive(Debug, Clone, Default)]
pub struct OriginDiscoveryInput {
    /// Expected public or upstream `Host` name used to filter same-origin `Sitemap:` and `/llms.txt` URLs.
    pub expected_host: Option<String>,
    /// Verified non-HTML `/robots.txt` body, if present (`200 OK`).
    pub robots_txt: Option<String>,
    /// Verified non-HTML `/llms.txt` body, if present (`200 OK`).
    pub llms_txt: Option<String>,
    /// Whether `/llms-full.txt` exists as an authentic non-HTML document (`200 OK`).
    pub has_llms_full_txt: bool,
    /// Whether `/.well-known/api-catalog` (RFC 9727) exists as an authentic non-HTML document (`200 OK`).
    pub has_api_catalog: bool,
    /// Whether `/.well-known/mcp.json` exists as an authentic non-HTML document (`200 OK`).
    pub has_mcp_json: bool,
}

/// Structured discovery & policy-alignment report returned by `POST /api/bots/discover-origin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginAgentDiscoveryReport {
    /// Normalized virtual-host domain scoped to this origin scan, when multi-domain routing is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_host: Option<String>,
    /// Authentic agent/crawler discovery files found on the origin (`200 OK`, non-HTML).
    pub discovered_files: Vec<String>,
    /// Discovered agent/sitemap/companion paths NOT yet exempted under the current `[[routes]]` policy.
    pub missing_exempt_routes: Vec<String>,
    /// Explicit crawler-intent mismatches between origin `/robots.txt` and `[bots]`.
    pub bot_conflicts: Vec<BotPolicyConflict>,
    /// Exact `Content-Signal` header value corresponding to the current `[bots]` policy.
    pub content_signal_preview: String,
}

/// Returns the static zero-allocation `Content-Signal` header value derived 1:1 from `[bots]`.
#[must_use]
pub const fn content_signal_header_value(bots: &BotsConfig) -> &'static str {
    let search = matches!(bots.seo_engines, BotPolicyAction::Allow);
    let ai_input = matches!(bots.ai_search, BotPolicyAction::Allow);
    let ai_train = matches!(bots.ai_training, BotPolicyAction::Allow);
    match (search, ai_input, ai_train) {
        (true, true, true) => "search=yes, ai-input=yes, ai-train=yes",
        (true, true, false) => "search=yes, ai-input=yes, ai-train=no",
        (true, false, true) => "search=yes, ai-input=no, ai-train=yes",
        (true, false, false) => "search=yes, ai-input=no, ai-train=no",
        (false, true, true) => "search=no, ai-input=yes, ai-train=yes",
        (false, true, false) => "search=no, ai-input=yes, ai-train=no",
        (false, false, true) => "search=no, ai-input=no, ai-train=yes",
        (false, false, false) => "search=no, ai-input=no, ai-train=no",
    }
}

/// Rejects SPA soft-200 HTML fallbacks (`index.html`) and empty bodies when probing machine endpoints.
#[must_use]
pub fn is_authentic_discovery_payload(
    is_2xx_success: bool,
    content_type: Option<&str>,
    body: &[u8],
) -> bool {
    if !is_2xx_success {
        return false;
    }
    if let Some(raw_ct) = content_type {
        let essence = raw_ct.split(';').next().unwrap_or("").trim();
        if essence.eq_ignore_ascii_case("text/html")
            || essence.eq_ignore_ascii_case("application/xhtml+xml")
        {
            return false;
        }
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let prefix_bytes = trimmed.as_bytes();
    let starts_with_doctype = prefix_bytes
        .get(..14)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"<!doctype html"));
    let starts_with_html = prefix_bytes
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"<html"));
    !starts_with_doctype && !starts_with_html
}

/// Analyzes probed `/robots.txt`, `/llms.txt`, and `/.well-known/*` payloads against the active
/// gateway `BotsConfig` and `RouteRule` list.
#[must_use]
pub fn analyze_origin_discovery(
    input: &OriginDiscoveryInput,
    current_bots: &BotsConfig,
    current_routes: &[RouteRule],
    exempt_static_assets: bool,
) -> OriginAgentDiscoveryReport {
    analyze_origin_discovery_for_scope(
        input,
        None,
        false,
        current_bots,
        current_routes,
        exempt_static_assets,
    )
}

/// Analyzes probed origin discovery payloads under an optional virtual-host scope (`scanned_host`
/// or `explicit_global_scope` for the default backend in multi-domain deployments).
#[must_use]
pub fn analyze_origin_discovery_for_scope(
    input: &OriginDiscoveryInput,
    scanned_host: Option<&str>,
    explicit_global_scope: bool,
    current_bots: &BotsConfig,
    current_routes: &[RouteRule],
    exempt_static_assets: bool,
) -> OriginAgentDiscoveryReport {
    let mut discovered_files: Vec<String> = Vec::new();
    let mut candidate_exempt_paths: Vec<String> = Vec::new();
    let expected_host = input.expected_host.as_deref();

    let parsed_robots = input.robots_txt.as_deref().map(|raw| {
        discovered_files.push(String::from("/robots.txt"));
        parse_robots_txt(raw, expected_host)
    });

    if let Some(robots) = &parsed_robots {
        for sitemap in &robots.sitemap_paths {
            push_unique(&mut discovered_files, sitemap);
            push_unique(&mut candidate_exempt_paths, sitemap);
        }
    }

    if let Some(llms_body) = input.llms_txt.as_deref() {
        push_unique(&mut discovered_files, "/llms.txt");
        push_unique(&mut candidate_exempt_paths, "/llms.txt");
        for companion in parse_llms_txt_companion_paths(llms_body, expected_host) {
            push_unique(&mut candidate_exempt_paths, &companion);
        }
    }
    if input.has_llms_full_txt {
        push_unique(&mut discovered_files, "/llms-full.txt");
        push_unique(&mut candidate_exempt_paths, "/llms-full.txt");
    }
    if input.has_api_catalog {
        push_unique(&mut discovered_files, "/.well-known/api-catalog");
        push_unique(&mut candidate_exempt_paths, "/.well-known/api-catalog");
    }
    if input.has_mcp_json {
        push_unique(&mut discovered_files, "/.well-known/mcp.json");
        push_unique(&mut candidate_exempt_paths, "/.well-known/mcp.json");
    }

    let expected_normalized_host = expected_host.and_then(normalize_request_host);
    let target_host_scope = if explicit_global_scope {
        None
    } else {
        scanned_host.or(expected_normalized_host.as_deref())
    };
    let missing_exempt_routes = candidate_exempt_paths
        .into_iter()
        .filter(|path| {
            !is_path_open_to_unverified_agents(
                target_host_scope,
                path,
                current_routes,
                exempt_static_assets,
            )
        })
        .collect();

    let bot_conflicts = parsed_robots
        .map(|robots| detect_bot_conflicts(&robots, current_bots))
        .unwrap_or_default();

    OriginAgentDiscoveryReport {
        scanned_host: scanned_host.map(str::to_owned),
        discovered_files,
        missing_exempt_routes,
        bot_conflicts,
        content_signal_preview: String::from(content_signal_header_value(current_bots)),
    }
}

fn rule_host_covers_scope(rule_host: Option<&str>, target_scope: Option<&str>) -> bool {
    let Some(clean_rule_host) = rule_host.map(str::trim).filter(|host| !host.is_empty()) else {
        return true;
    };
    let Some(clean_target) = target_scope.map(str::trim).filter(|host| !host.is_empty()) else {
        return false;
    };
    if let Some(target_suffix) = clean_target.strip_prefix("*.") {
        let normalized_rule = clean_rule_host.strip_suffix('.').unwrap_or(clean_rule_host);
        normalized_rule.eq_ignore_ascii_case(clean_target)
            || (normalized_rule.starts_with("*.")
                && host_pattern_matches(normalized_rule, target_suffix))
    } else {
        host_pattern_matches(clean_rule_host, clean_target)
    }
}

fn is_path_open_to_unverified_agents(
    target_host_scope: Option<&str>,
    path: &str,
    routes: &[RouteRule],
    exempt_static_assets: bool,
) -> bool {
    if matches!(path, "/robots.txt" | "/.well-known/security.txt") {
        return true;
    }
    for rule in routes {
        if rule_host_covers_scope(rule.host.as_deref(), target_host_scope)
            && rule.matches_path(path)
        {
            if rule.level == RouteGateLevel::Exempt {
                return true;
            }
            return rule.pattern == "/*"
                && exempt_static_assets
                && has_exempt_static_extension(path);
        }
    }
    exempt_static_assets && has_exempt_static_extension(path)
}

#[derive(Debug, Default)]
struct ParsedRobotsTxt {
    sitemap_paths: Vec<String>,
    explicit_intents: Vec<(BotCategoryField, BotPolicyAction, String)>,
}

#[derive(Debug, Default)]
struct AgentGroupBuilder {
    agents: Vec<String>,
    saw_rules: bool,
    allows_root: bool,
    disallows_root: bool,
    signals: Vec<(BotCategoryField, BotPolicyAction)>,
}

impl AgentGroupBuilder {
    fn flush_into(&mut self, out: &mut Vec<(BotCategoryField, BotPolicyAction, String)>) {
        if self.agents.is_empty() {
            return;
        }
        let root_intent = if self.disallows_root && !self.allows_root {
            Some(BotPolicyAction::Deny)
        } else if self.allows_root {
            Some(BotPolicyAction::Allow)
        } else {
            None
        };

        for ua in &self.agents {
            let ua_lower = ua.to_ascii_lowercase();
            if ua_lower == "*" {
                for &(field, action) in &self.signals {
                    upsert_intent(
                        out,
                        field,
                        action,
                        format!("Content-Signal ({})", signal_name(field)),
                    );
                }
                continue;
            }
            if let Some(field) = classify_robots_agent_token(&ua_lower) {
                if let Some(&(_, sig_action)) = self.signals.iter().find(|(f, _)| *f == field) {
                    upsert_intent(out, field, sig_action, format!("User-agent: {ua}"));
                } else if let Some(intent) = root_intent {
                    upsert_intent(out, field, intent, format!("User-agent: {ua}"));
                }
            }
        }
        self.agents.clear();
        self.saw_rules = false;
        self.allows_root = false;
        self.disallows_root = false;
        self.signals.clear();
    }
}

fn upsert_intent(
    list: &mut Vec<(BotCategoryField, BotPolicyAction, String)>,
    field: BotCategoryField,
    action: BotPolicyAction,
    hint: String,
) {
    if let Some(existing) = list.iter_mut().find(|(f, _, _)| *f == field) {
        existing.1 = action;
        existing.2 = hint;
    } else {
        list.push((field, action, hint));
    }
}

const fn signal_name(field: BotCategoryField) -> &'static str {
    match field {
        BotCategoryField::SeoEngines => "search",
        BotCategoryField::AiSearch | BotCategoryField::AiCoding => "ai-input",
        BotCategoryField::AiTraining => "ai-train",
    }
}

fn parse_robots_txt(text: &str, expected_host: Option<&str>) -> ParsedRobotsTxt {
    let mut parsed = ParsedRobotsTxt::default();
    let mut group = AgentGroupBuilder::default();

    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let uncommented = raw_line.split('#').next().unwrap_or("").trim();
        if uncommented.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = uncommented.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        if key.eq_ignore_ascii_case("sitemap") {
            if parsed.sitemap_paths.len() < MAX_DISCOVERED_SITEMAPS
                && let Some(path) = extract_discovery_path(val, expected_host, true)
            {
                push_unique(&mut parsed.sitemap_paths, &path);
            }
            continue;
        }

        if key.eq_ignore_ascii_case("user-agent") {
            if group.saw_rules {
                group.flush_into(&mut parsed.explicit_intents);
            }
            if !val.is_empty() {
                group.agents.push(String::from(val));
            }
            continue;
        }

        if group.agents.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("disallow") {
            group.saw_rules = true;
            let cleaned = val.trim_end_matches('*');
            if val.is_empty() {
                group.allows_root = true;
            } else if cleaned == "/" {
                group.disallows_root = true;
            }
        } else if key.eq_ignore_ascii_case("allow") {
            group.saw_rules = true;
            let cleaned = val.trim_end_matches('*');
            if cleaned == "/" {
                group.allows_root = true;
            }
        } else if key.eq_ignore_ascii_case("content-signal") {
            group.saw_rules = true;
            parse_content_signal_tokens(val, &mut group.signals);
        }
    }
    group.flush_into(&mut parsed.explicit_intents);
    parsed
}

fn parse_content_signal_tokens(
    raw_value: &str,
    out: &mut Vec<(BotCategoryField, BotPolicyAction)>,
) {
    for token in raw_value.split(',') {
        let Some((k, v)) = token.trim().split_once('=') else {
            continue;
        };
        let action = if v.trim().eq_ignore_ascii_case("yes") {
            BotPolicyAction::Allow
        } else if v.trim().eq_ignore_ascii_case("no") {
            BotPolicyAction::Deny
        } else {
            continue;
        };
        let k_trim = k.trim();
        if k_trim.eq_ignore_ascii_case("search") {
            out.push((BotCategoryField::SeoEngines, action));
        } else if k_trim.eq_ignore_ascii_case("ai-input") {
            out.push((BotCategoryField::AiSearch, action));
        } else if k_trim.eq_ignore_ascii_case("ai-train") {
            out.push((BotCategoryField::AiTraining, action));
        }
    }
}

fn classify_robots_agent_token(ua_lower: &str) -> Option<BotCategoryField> {
    if matches!(
        ua_lower,
        "googlebot" | "bingbot" | "baiduspider" | "applebot" | "duckduckbot" | "yandexbot"
    ) {
        return Some(BotCategoryField::SeoEngines);
    }
    if matches!(
        ua_lower,
        "oai-searchbot" | "perplexitybot" | "duckassistbot"
    ) {
        return Some(BotCategoryField::AiSearch);
    }
    if matches!(
        ua_lower,
        "chatgpt-user" | "claude-user" | "claude-web" | "perplexity-user"
    ) {
        return Some(BotCategoryField::AiCoding);
    }
    if matches!(
        ua_lower,
        "gptbot"
            | "claudebot"
            | "anthropic-ai"
            | "bytespider"
            | "ccbot"
            | "google-extended"
            | "applebot-extended"
            | "petalbot"
            | "meta-externalagent"
    ) {
        return Some(BotCategoryField::AiTraining);
    }
    None
}

fn detect_bot_conflicts(
    robots: &ParsedRobotsTxt,
    current_bots: &BotsConfig,
) -> Vec<BotPolicyConflict> {
    let mut conflicts = Vec::new();
    for (field, robots_action, source_hint) in &robots.explicit_intents {
        let gateway_action = match field {
            BotCategoryField::SeoEngines => current_bots.seo_engines,
            BotCategoryField::AiSearch => current_bots.ai_search,
            BotCategoryField::AiCoding => current_bots.ai_coding,
            BotCategoryField::AiTraining => current_bots.ai_training,
        };
        let is_conflict = matches!(
            (*robots_action, gateway_action),
            (
                BotPolicyAction::Allow,
                BotPolicyAction::Deny | BotPolicyAction::Challenge
            ) | (BotPolicyAction::Deny, BotPolicyAction::Allow)
        );
        if is_conflict {
            conflicts.push(BotPolicyConflict {
                field: *field,
                gateway_action,
                robots_action: *robots_action,
                source_hint: source_hint.clone(),
            });
        }
    }
    conflicts
}

fn parse_llms_txt_companion_paths(text: &str, expected_host: Option<&str>) -> Vec<String> {
    let mut paths = Vec::new();
    for line in text.lines() {
        let mut remainder = line.trim();
        while let Some(open_bracket) = remainder.find("](") {
            let after_open = remainder
                .get(open_bracket.saturating_add(2)..)
                .unwrap_or("");
            let Some(close_paren) = after_open.find(')') else {
                break;
            };
            let raw_target = after_open
                .get(..close_paren)
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("");
            if let Some(clean_path) = extract_discovery_path(raw_target, expected_host, false)
                && is_machine_text_companion_path(&clean_path)
            {
                push_unique(&mut paths, &clean_path);
                if paths.len() >= MAX_DISCOVERED_COMPANION_DOCS {
                    return paths;
                }
            }
            remainder = after_open
                .get(close_paren.saturating_add(1)..)
                .unwrap_or("");
        }
    }
    paths
}

fn is_machine_text_companion_path(path: &str) -> bool {
    if matches!(
        path,
        "/robots.txt" | "/llms.txt" | "/llms-full.txt" | "/.well-known/security.txt"
    ) {
        return false;
    }
    let Some((_, ext)) = path.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("txt")
}

fn extract_discovery_path(
    raw_target: &str,
    expected_host: Option<&str>,
    allow_domain_when_host_is_local: bool,
) -> Option<String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'*') {
        return None;
    }
    let without_fragment = trimmed.split('#').next().unwrap_or("").trim();
    let without_query = without_fragment.split('?').next().unwrap_or("").trim();

    let path_part = if let Some(after_http) = without_query
        .strip_prefix("https://")
        .or_else(|| without_query.strip_prefix("http://"))
        .or_else(|| without_query.strip_prefix("HTTPS://"))
        .or_else(|| without_query.strip_prefix("HTTP://"))
    {
        let idx = after_http.find('/')?;
        let url_authority = after_http.get(..idx).unwrap_or("");
        let rest_path = after_http.get(idx..).unwrap_or("/");
        let host_ok = match expected_host {
            Some(exp) => {
                authority_host_matches(url_authority, exp)
                    || (allow_domain_when_host_is_local && is_local_or_ip_authority(exp))
            }
            None => allow_domain_when_host_is_local,
        };
        if !host_ok {
            return None;
        }
        rest_path
    } else if without_query.starts_with('/') && !without_query.starts_with("//") {
        without_query
    } else {
        return None;
    };

    let canonical = canonicalize_policy_path(path_part);
    if canonical == "/" || canonical.len() > 256 {
        return None;
    }
    Some(canonical.into_owned())
}

fn strip_authority_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    if trimmed.starts_with('[') {
        trimmed
            .split(']')
            .next()
            .and_then(|s| s.strip_prefix('['))
            .unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    }
}

fn is_local_or_ip_authority(authority: &str) -> bool {
    let host = strip_authority_port(authority);
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok()
}

fn authority_host_matches(url_authority: &str, expected_authority: &str) -> bool {
    let url_host = strip_authority_port(url_authority);
    let expected_host = strip_authority_port(expected_authority);
    url_host.eq_ignore_ascii_case(expected_host)
        || (expected_host.starts_with("*.") && host_pattern_matches(expected_host, url_host))
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(String::from(item));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_signal_maps_bots_config_without_allocation() {
        let mut bots = BotsConfig::default();
        assert_eq!(
            content_signal_header_value(&bots),
            "search=yes, ai-input=yes, ai-train=no"
        );
        bots.ai_search = BotPolicyAction::Deny;
        bots.ai_training = BotPolicyAction::Allow;
        assert_eq!(
            content_signal_header_value(&bots),
            "search=yes, ai-input=no, ai-train=yes"
        );
    }

    #[test]
    fn rejects_spa_soft_200_html_fallbacks_and_multibyte_boundaries() {
        assert!(!is_authentic_discovery_payload(
            false,
            Some("text/plain"),
            b"User-agent: *"
        ));
        assert!(!is_authentic_discovery_payload(
            true,
            Some("text/html; charset=utf-8"),
            b"User-agent: *"
        ));
        assert!(!is_authentic_discovery_payload(
            true,
            Some("text/plain"),
            b"  \n<!DOCTYPE html><html><body>SPA</body></html>"
        ));
        assert!(!is_authentic_discovery_payload(true, None, b"   "));
        // Multi-byte UTF-8 (`—` spanning bytes 30..33) around byte 32 must succeed cleanly:
        let multibyte_llms =
            "# SilkGate — Discovery Docs — Overview & API Reference\n- [Guide](/docs/guide.md)\n";
        assert!(is_authentic_discovery_payload(
            true,
            Some("text/markdown; charset=utf-8"),
            multibyte_llms.as_bytes()
        ));
    }

    #[test]
    fn analyzes_robots_llms_and_detects_explicit_conflicts_without_wildcard_false_positives() {
        let robots = "\
# Global SEO default must NOT trigger a false AI-training conflict
User-agent: *
Allow: /

User-agent: GPTBot
User-agent: ClaudeBot
Disallow: /

User-agent: OAI-SearchBot
Disallow: /

User-agent: ChatGPT-User
Allow: /

Sitemap: https://docs.example.com/sitemap.xml
Sitemap: https://cdn.other.example/external-sitemap.xml
";
        let llms = "\
# Example Docs
- [Quickstart](/docs/quickstart.md)
- [API Reference](https://docs.example.com/docs/api.md#auth)
- [External Repo](https://github.com/example/repo/blob/main/README.md)
- [HTML Page](/docs/overview)
";
        let input = OriginDiscoveryInput {
            expected_host: Some(String::from("docs.example.com:443")),
            robots_txt: Some(String::from(robots)),
            llms_txt: Some(String::from(llms)),
            has_llms_full_txt: true,
            has_api_catalog: true,
            has_mcp_json: false,
        };
        let bots = BotsConfig::default(); // seo=allow, ai_search=allow, ai_coding=challenge, ai_training=deny
        let routes = vec![
            RouteRule {
                host: None,
                pattern: String::from("/llms.txt"),
                level: RouteGateLevel::Exempt,
                require_dynamic_sig: false,
                session_rpm: None,
            },
            RouteRule {
                host: None,
                pattern: String::from("/*"),
                level: RouteGateLevel::Silent,
                require_dynamic_sig: false,
                session_rpm: None,
            },
        ];

        let report = analyze_origin_discovery(&input, &bots, &routes, true);
        assert_eq!(
            report.discovered_files,
            vec![
                "/robots.txt",
                "/sitemap.xml",
                "/llms.txt",
                "/llms-full.txt",
                "/.well-known/api-catalog"
            ]
        );
        // `/robots.txt` (RFC 9309) and `/llms.txt` (already exempted) are omitted from missing_exempt_routes;
        // cross-origin `cdn.other.example` and `github.com` are rejected!
        assert_eq!(
            report.missing_exempt_routes,
            vec![
                "/sitemap.xml",
                "/docs/quickstart.md",
                "/docs/api.md",
                "/llms-full.txt",
                "/.well-known/api-catalog"
            ]
        );
        // `GPTBot Disallow: /` matches `ai_training = deny` (no conflict).
        // `OAI-SearchBot Disallow: /` conflicts with `ai_search = allow`.
        // `ChatGPT-User Allow: /` conflicts with `ai_coding = challenge`.
        assert_eq!(report.bot_conflicts.len(), 2);
        assert_eq!(
            report
                .bot_conflicts
                .first()
                .map(|item| (item.field, item.robots_action)),
            Some((BotCategoryField::AiSearch, BotPolicyAction::Deny))
        );
        assert_eq!(
            report
                .bot_conflicts
                .get(1)
                .map(|item| (item.field, item.robots_action)),
            Some((BotCategoryField::AiCoding, BotPolicyAction::Allow))
        );
    }

    #[test]
    fn parses_robots_content_signal_directives_and_local_host_sitemap() {
        let robots = "\
User-agent: *
Content-Signal: search=yes, ai-input=yes, ai-train=yes
Allow: /
Sitemap: https://prod.example.com/sitemap-index.xml
";
        let input = OriginDiscoveryInput {
            expected_host: Some(String::from("127.0.0.1:8080")),
            robots_txt: Some(String::from(robots)),
            ..OriginDiscoveryInput::default()
        };
        let report = analyze_origin_discovery(&input, &BotsConfig::default(), &[], true);
        assert_eq!(report.missing_exempt_routes, vec!["/sitemap-index.xml"]);
        assert_eq!(report.bot_conflicts.len(), 1);
        assert_eq!(
            report
                .bot_conflicts
                .first()
                .map(|item| (item.field, item.robots_action)),
            Some((BotCategoryField::AiTraining, BotPolicyAction::Allow))
        );
    }

    #[test]
    fn scoped_discovery_isolates_domain_exemptions_and_supports_wildcard_site_sitemaps() {
        let input = OriginDiscoveryInput {
            expected_host: Some(String::from("*.docs.example.com")),
            robots_txt: Some(String::from(
                "User-agent: *\nAllow: /\nSitemap: https://v2.docs.example.com/sitemap.xml\n",
            )),
            llms_txt: Some(String::from("# Docs\n- [Guide](/guide.md)\n")),
            ..OriginDiscoveryInput::default()
        };
        // Exact rule on `probe.docs.example.com` or `chat.example.com` MUST NOT hide missing routes
        // for `*.docs.example.com`, whereas `*.docs.example.com` exemption DOES cover `/llms.txt`:
        let routes = vec![
            RouteRule::new("/sitemap.xml", RouteGateLevel::Exempt)
                .with_host("probe.docs.example.com"),
            RouteRule::new("/guide.md", RouteGateLevel::Exempt).with_host("chat.example.com"),
            RouteRule::new("/llms.txt", RouteGateLevel::Exempt).with_host("*.docs.example.com"),
            RouteRule::new("/*", RouteGateLevel::Silent),
        ];

        let wildcard_report = analyze_origin_discovery_for_scope(
            &input,
            Some("*.docs.example.com"),
            false,
            &BotsConfig::default(),
            &routes,
            true,
        );
        assert_eq!(
            wildcard_report.scanned_host.as_deref(),
            Some("*.docs.example.com")
        );
        assert_eq!(
            wildcard_report.missing_exempt_routes,
            vec!["/sitemap.xml", "/guide.md"]
        );

        // Explicit global scan (`Default backend`) ignores domain-only exemptions:
        let global_report = analyze_origin_discovery_for_scope(
            &OriginDiscoveryInput {
                expected_host: Some(String::from("127.0.0.1:3000")),
                llms_txt: Some(String::from("# Root\n")),
                ..OriginDiscoveryInput::default()
            },
            None,
            true,
            &BotsConfig::default(),
            &routes,
            true,
        );
        assert_eq!(global_report.scanned_host, None);
        assert_eq!(global_report.missing_exempt_routes, vec!["/llms.txt"]);
    }
}
