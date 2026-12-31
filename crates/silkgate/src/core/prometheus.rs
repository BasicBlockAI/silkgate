//! Prometheus text exposition (`text/plain; version=0.0.4`) renderer for gateway metrics.

use std::fmt::Write as _;

use super::bots::CrawlerKind;
use super::metrics::{GatewayMetrics, MetricsSnapshot};

impl GatewayMetrics {
    /// Exports all counters in standard Prometheus text format (`text/plain; version=0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(2_048);

        let _ = writeln!(
            out,
            "# HELP silkgate_requests_passed_total Requests forwarded to upstream origin."
        );
        let _ = writeln!(out, "# TYPE silkgate_requests_passed_total counter");
        let _ = writeln!(
            out,
            "silkgate_requests_passed_total{{kind=\"human\"}} {}",
            snap.human_passed_total
        );
        let _ = writeln!(
            out,
            "silkgate_requests_passed_total{{kind=\"exempt\"}} {}",
            snap.exempt_passed_total
        );
        let _ = writeln!(
            out,
            "# HELP silkgate_rolling_60s_requests Requests observed during the trailing 60-second window."
        );
        let _ = writeln!(out, "# TYPE silkgate_rolling_60s_requests gauge");
        let _ = writeln!(
            out,
            "silkgate_rolling_60s_requests{{outcome=\"passed\"}} {}",
            snap.recent_60s_passed
        );
        let _ = writeln!(
            out,
            "silkgate_rolling_60s_requests{{outcome=\"intercepted\"}} {}",
            snap.recent_60s_intercepted
        );

        let _ = writeln!(
            out,
            "# HELP silkgate_challenges_total Visitor challenges issued, solved, escalated, and rejected."
        );
        let _ = writeln!(out, "# TYPE silkgate_challenges_total counter");
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"silent\",outcome=\"issued\"}} {}",
            snap.silent_challenges_issued
        );
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"checkbox\",outcome=\"issued\"}} {}",
            snap.checkbox_challenges_issued
        );
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"silent\",outcome=\"solved\"}} {}",
            snap.silent_challenges_solved
        );
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"checkbox\",outcome=\"solved\"}} {}",
            snap.checkbox_challenges_solved
        );
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"silent\",outcome=\"escalated\"}} {}",
            snap.challenges_escalated
        );
        let _ = writeln!(
            out,
            "silkgate_challenges_total{{tier=\"all\",outcome=\"rejected\"}} {}",
            snap.challenges_rejected
        );
        let _ = writeln!(
            out,
            "# HELP silkgate_datacenter_escalations_total Silent routes escalated to Checkbox due to cloud datacenter ASNs."
        );
        let _ = writeln!(out, "# TYPE silkgate_datacenter_escalations_total counter");
        let _ = writeln!(
            out,
            "silkgate_datacenter_escalations_total {}",
            snap.datacenter_escalations_total
        );
        let _ = writeln!(
            out,
            "# HELP silkgate_country_escalations_total Silent routes escalated to Checkbox due to GeoIP country rules."
        );
        let _ = writeln!(out, "# TYPE silkgate_country_escalations_total counter");
        let _ = writeln!(
            out,
            "silkgate_country_escalations_total {}",
            snap.country_escalations_total
        );

        let _ = writeln!(
            out,
            "# HELP silkgate_security_blocks_total Cryptographic cookie-export, replay, and proxy-pool blocks."
        );
        let _ = writeln!(out, "# TYPE silkgate_security_blocks_total counter");
        let _ = writeln!(
            out,
            "silkgate_security_blocks_total{{reason=\"cookie_export\"}} {}",
            snap.cookie_exports_blocked
        );
        let _ = writeln!(
            out,
            "silkgate_security_blocks_total{{reason=\"replay_or_pool\"}} {}",
            snap.replays_or_pools_blocked
        );
        let _ = writeln!(
            out,
            "silkgate_security_blocks_total{{reason=\"dynamic_api_sig\"}} {}",
            snap.dynamic_sigs_blocked
        );
        let _ = writeln!(
            out,
            "silkgate_security_blocks_total{{reason=\"session_rate_limit\"}} {}",
            snap.session_rate_limited_total
        );
        let _ = writeln!(
            out,
            "# HELP silkgate_upstream_errors_total Upstream origin connection or 5xx errors."
        );
        let _ = writeln!(out, "# TYPE silkgate_upstream_errors_total counter");
        let _ = writeln!(
            out,
            "silkgate_upstream_errors_total {}",
            snap.upstream_errors_total
        );

        append_crawler_and_asn_prometheus(&mut out, &snap);
        out
    }
}

fn append_crawler_and_asn_prometheus(out: &mut String, snap: &MetricsSnapshot) {
    let _ = writeln!(
        out,
        "# HELP silkgate_event_logs_dropped_total Non-blocking JSONL event stream records dropped under queue saturation."
    );
    let _ = writeln!(out, "# TYPE silkgate_event_logs_dropped_total counter");
    let _ = writeln!(
        out,
        "silkgate_event_logs_dropped_total {}",
        snap.event_logs_dropped_total
    );
    let gear_val = u8::from(snap.gearbox.active_gear == super::gearbox::GearboxGear::Escalated);
    let _ = writeln!(
        out,
        "# HELP silkgate_gearbox_escalated Experimental Auto-Gearbox active state (0=normal, 1=escalated)."
    );
    let _ = writeln!(out, "# TYPE silkgate_gearbox_escalated gauge");
    let _ = writeln!(out, "silkgate_gearbox_escalated {gear_val}");
    let _ = writeln!(
        out,
        "# HELP silkgate_gearbox_auto_escalations_total Cumulative Auto-Gearbox D1->D2 transitions."
    );
    let _ = writeln!(
        out,
        "# TYPE silkgate_gearbox_auto_escalations_total counter"
    );
    let _ = writeln!(
        out,
        "silkgate_gearbox_auto_escalations_total {}",
        snap.gearbox.auto_escalations_total
    );
    let _ = writeln!(
        out,
        "# HELP silkgate_crawler_requests_total Classified crawler traffic by category and action."
    );
    let _ = writeln!(out, "# TYPE silkgate_crawler_requests_total counter");
    for (kind, bucket) in [
        (CrawlerKind::VerifiedSeo, snap.verified_seo),
        (CrawlerKind::SocialPreview, snap.social_preview),
        (CrawlerKind::AiSearch, snap.ai_search),
        (CrawlerKind::AiCoding, snap.ai_coding),
        (CrawlerKind::AiTraining, snap.ai_training),
        (CrawlerKind::SpoofedSeo, snap.spoofed_seo),
    ] {
        let label = kind.as_str();
        let _ = writeln!(
            out,
            "silkgate_crawler_requests_total{{category=\"{label}\",action=\"allow\"}} {}",
            bucket.allowed
        );
        let _ = writeln!(
            out,
            "silkgate_crawler_requests_total{{category=\"{label}\",action=\"challenge\"}} {}",
            bucket.challenged
        );
        let _ = writeln!(
            out,
            "silkgate_crawler_requests_total{{category=\"{label}\",action=\"deny\"}} {}",
            bucket.denied
        );
    }

    if !snap.top_asns.is_empty() {
        let _ = writeln!(
            out,
            "# HELP silkgate_asn_requests_total Top Autonomous System traffic observed by outcome."
        );
        let _ = writeln!(out, "# TYPE silkgate_asn_requests_total counter");
        for item in &snap.top_asns {
            let dc_flag = if item.is_datacenter { "true" } else { "false" };
            for (outcome, count) in [
                ("allow", item.allowed),
                ("challenge", item.challenged),
                ("deny", item.denied),
            ] {
                let _ = writeln!(
                    out,
                    "silkgate_asn_requests_total{{asn=\"AS{}\",country=\"{}\",datacenter=\"{dc_flag}\",action=\"{outcome}\"}} {count}",
                    item.asn, item.country
                );
            }
        }
    }

    if !snap.top_countries.is_empty() {
        let _ = writeln!(
            out,
            "# HELP silkgate_country_requests_total Top ISO country traffic observed by outcome."
        );
        let _ = writeln!(out, "# TYPE silkgate_country_requests_total counter");
        for item in &snap.top_countries {
            for (outcome, count) in [
                ("allow", item.allowed),
                ("challenge", item.challenged),
                ("deny", item.denied),
            ] {
                let _ = writeln!(
                    out,
                    "silkgate_country_requests_total{{country=\"{}\",action=\"{outcome}\"}} {count}",
                    item.country
                );
            }
        }
    }
}
