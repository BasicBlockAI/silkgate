export const help = {
  diagnostics: {
    untrusted_private_proxy: {
      title: "Visitors share a single proxy IP",
      detail: "The internal reverse proxy at {ip} sends X-Forwarded-For but is missing from server.trusted_proxies. All visitors behind it appear under its IP.",
      remedy: "Use network_mode: host for local Nginx (recommended), or add {ip} or its trusted Docker bridge CIDR to server.trusted_proxies in silkgate.toml.",
    },
    untrusted_cdn: {
      title: "A CDN may be masking visitor IPs",
      detail: "Most external connections, including one from {ip}, carry CF-Connecting-IP or X-Forwarded-For. A CDN may be missing from server.trusted_proxies.",
      remedy: "Add the CDN’s published origin-facing CIDRs before using “Block IP” to avoid blocking an entire edge node.",
    },
    missing_forwarded_proto: {
      title: "Missing X-Forwarded-Proto",
      detail: "Without this header from the trusted HTTP proxy, SilkGate can’t detect HTTPS visits to set the Secure flag on the pass cookie.",
      remedy: "Add this directive and reload Nginx. The next HTTPS request clears the warning.",
    },
    geoip_unloaded: {
      title: "Offline GeoIP or ASN data is missing",
      detail: "Download the .mmdb files to see top networks and country tags immediately.",
      remedy: "If datacenter checks are enabled, traffic from cloud ASNs also steps up from Silent to Checkbox automatically.",
    },
  },
  overview: {
    zeroClick: "Share of completed browser checks that needed no click. The silent check typically takes < 15 ms. A dash (—) appears until the first check completes.",
    exemptAssets: "By default, .js, .css, images, fonts and standard paths like /robots.txt pass through with 0 ms of verification time. Exempt routes do too.",
    sessionIntegrity: "Counts rejected checks, replays and cookies that fail the browser or TLS match. Replayed or tampered X-Silkgate-Sig requests count under API Shield.",
    cloudEscalated: "Visits from cloud datacenter ASNs or step-up countries that moved from silent verification to a single click. Visitors can still proceed without a 403.",
  },
  routes: {
    tier: "Use Silent WASM by default for a background check (< 15 ms).\nChoose Checkbox for a single confirmation on /login* or at checkout.\nReserve Exempt (0 ms) for server webhooks, health checks and native app APIs.",
    sessionRpm: "Each route counts requests by the session_id in the encrypted cookie. Even 200 people on one office Wi-Fi network have separate quotas. Excess requests get HTTP 429 with Retry-After.",
    dynamicSig:
      "Each browser fetch or XHR (same-origin or within your shared signing domain) needs a single-use X-Silkgate-Sig from sdk.js, bound to the destination host and URL within a 2,048-request replay window. Leave off for server-to-server webhooks.",
  },
  allowPath: "“Exempt path” puts an exact match at the top of Route rules and reloads the policy immediately.",
  bots: {
    seoEngines: "Google, Bing, Baidu and Apple crawlers must pass a forward-confirmed reverse DNS check (FCrDNS).",
    socialPreviews: "Link previews for WeChat, Feishu, Slack, Telegram and X share a per-minute limit on each subnet.",
    aiSearch: "ChatGPT Search and Perplexity cite web sources. SilkGate checks their DNS (FCrDNS) or published IP ranges.",
    aiCoding: "Cursor and Claude-User fetch pages on demand. The subnet limit still applies when you select Allow.",
    aiTraining: "GPTBot, ClaudeBot, Bytespider and CCBot collect training data in bulk. Keep Deny to save bandwidth.",
    spoofedBots: "These requests claim to be search or AI crawlers but fail DNS or IP checks. We strongly recommend Deny.",
    autoSync: "Periodically fetches official AI search IP ranges, rejects overly broad CIDR masks and caches the list locally.",
    emitContentSignals: "Adds a zero-allocation Content-Signal response header (search, ai-input, ai-train) reflecting your SEO, AI search and AI training settings unless the origin already sends one.",
  },
  advanced: {
    bypassToken: "Only share X-Silkgate-Bypass with trusted services. Anyone with this token can skip verification.",
    loggingMode: "Write one JSON object per line on a sharded background writer without blocking request threads.",
    loggingScope: "Security logs challenges, blocks and 5xx errors. Choose All requests when compliance or incident forensics require 100% access logging.",
    loggingDetail: "Forensic adds X-Request-Id, sanitized URL query strings, Referer, protocol/TLS tier and a keyed 12-hex session tag that never exposes raw cookies.",
    loggingSize: "Choose 1–1024 MB per file, or set 0 when an external logrotate service manages rotation (send SIGHUP or reload after moving files).",
    loggingMaxFiles: "Keep 1–30 rotated history files (.1 to .N) in addition to the active .jsonl file.",
    loggingCompress: "Compresses rotated backups (.1.gz to .N.gz) asynchronously in the background, typically cutting log storage by 80–90%.",
    loggingExcludeHealth: "Omits /__silkgate/healthz and valid X-Silkgate-Bypass synthetic checks from normal pass logs.",
    loggingExcludeStatic: "In All requests mode, skips normal 200 passes on static subresources (.js, .css, images, fonts) so logs focus on pages and APIs.",
    loggingRedactQuery: "Replaces sensitive query values (token, key, secret, password, code, jwt, sig, auth) with [REDACTED] before writing to disk.",
    loggingPropagateReqId: "Forwards incoming trusted X-Request-Id headers (or mints a fresh trace ID) to your origin server and response headers so gateway and backend logs match 1:1.",
    loggingExcludePaths: "One path pattern per line (such as /healthz, /metrics or /internal/*) skipped on normal pass logs.",
    escalateDatacenter: "Cloud networks also host company VPNs. A single click on silent routes lets people through without a blanket 403.",
    escalateAsns: "Enter an ASN such as 24940 from Source networks to require a click for visitors from that network.",
    denyAsns: "Blocks the entire network with 403. Use only for scanners with no legitimate traffic.",
    targetCountries: "Pick your primary audience regions, or paste comma-separated ISO codes such as CN, HK, TW, SG.",
    escalateCountries: "Visitors from these countries confirm with a checkbox on Silent routes. Visitors with a silent pass confirm once; their session and rate-limit usage are preserved.",
    denyCountries: "Returns HTTP 403 immediately for traffic from these countries unless exempted by X-Silkgate-Bypass, allowed IPs or an Exempt route.",
    cookieTtl: "Visitors stay verified for 60–604800 seconds (default 4 hours). Single-page apps get a short grace period after expiry.",
    cookieDomain:
      "Use example.com to share pass cookies and allow cross-subdomain X-Silkgate-Sig signing across www.example.com and api.example.com (works with or without cross-origin cookies). Leave blank for a single host.",
    apiSigDomains:
      "Optional comma-separated parent domains (e.g. example.com, second-brand.com) allowed to share sdk.js API signatures across subdomains without sharing the navigation pass cookie, or across multiple domains hosted on this gateway.",
    verifyRpm: "Limits submissions per IPv4 /24 or IPv6 /48. Keep the default of 0 for shared office or campus networks.",
    socialRpm: "The default of 12 previews per subnet per minute protects the origin from floods of fake previews.",
    aiCodingRpm: "If you allow AI readers and IDEs, each subnet gets 10 requests per minute by default.",
    strictIp: "Off by default so mobile users can switch networks while browser and TLS checks stay active. Enable only on sensitive, fixed networks.",
    exemptStaticAssets: "On by default for non-navigation static subresources under a plain /* rule (reverse-proxy mode still catches dynamic HTML/JSON responses, while ForwardAuth exempts matching suffixes before origin execution). Turn off and exempt /assets/* explicitly to gate protected media, dynamic images or suffix-routed endpoints.",
    exposeIdentityHeaders: "Replaces incoming X-Silkgate-* headers with trusted Traffic-Class, Session, Country and ASN values when available.",
    allowIps: "Skip browser checks, crawler rules and API limits for trusted monitors, office addresses or partner servers.",
    denyIps: "The gateway returns 403 before contacting the origin. Use for known unwanted sources.",
    contactEmail: "Give visitors a way to report verification problems below the checkbox. Leave blank to hide it.",
    legalUrl: "Link to your privacy policy or legal notice using a path starting with / or a full HTTP or HTTPS URL.",
    legalLabel: "Leave blank to use the visitor’s browser language. Ten languages are available.",
    trustCloudflareIps:
      "Trusts Cloudflare’s published IPv4 and IPv6 origin-pull CIDRs immediately offline, and refreshes them automatically when official feed sync is enabled. /__silkgate/* already sends Cache-Control: no-store.",
    realIpHeader:
      "Honored only when the connecting proxy or intermediate hop belongs to trusted proxies or Cloudflare CIDRs (e.g. CF-Connecting-IP, Ali-CDN-Real-IP, EO-Connecting-IP). Leave blank to walk X-Forwarded-For right-to-left.",
    trustedProxies:
      "Loopback (127.0.0.1/32, ::1/128) is trusted by default. Add Docker bridge CIDRs or Alibaba Cloud / Tencent CDN origin-pull ranges here so visitor IPs, GeoIP and FCrDNS resolve accurately.",
    acmeEnabled:
      "Automatically requests and renews Let's Encrypt HTTPS certificates 30 days before expiry without Certbot or restarts (works over :443 TLS-ALPN-01 even when :80 is closed).",
    acmeDomains:
      "Exact public domains configured in Domains & backends without a custom PEM certificate are included automatically. List domains here for single-site setups or extra hostnames.",
    acmeEmail:
      "Optional contact address sent to Let's Encrypt for certificate notices. Leave blank for an email-less RFC 8555 account.",
    httpRedirectBind:
      "Serves /.well-known/acme-challenge/* and 308-redirects configured HTTP hosts to HTTPS. Leave blank to auto-bind :80 when listening on :443, or enter off when port 80 is unavailable (:443 TLS-ALPN-01 still works).",
    tlsManualFiles:
      "Fallback PEM fullchain and private key for standalone HTTPS when not using ACME or for wildcard domains.",
    gearboxEnabled: "Tracks latency and 5xx errors, excluding SSE and WebSockets. A surge in new visits during overload triggers a checkbox until the origin recovers.",
    gearboxSensitivity: "Higher sensitivity steps in sooner. Balanced suits most production sites.",
  },
  thresholds: {
    relaxed: "4× new traffic and either 5× latency or 10% 5xx errors.",
    balanced: "3× new traffic and either 3× latency or 5% 5xx errors.",
    strict: "2× new traffic and either 2× latency or 2% 5xx errors.",
  },
  duration: { day: "{n}d", hour: "{n}h", minute: "{n}m", second: "{n}s" },
  verifyRpm: {
    unlimitedRecommended: "Unlimited (recommended)",
    lowThresholdWarning: "Low cap (< 30). People sharing an office or campus network may hit the limit at peak times.",
  },
  toml: {
    title: "Quick Field Reference",
    sections: {
      "[server]": {
        "bind, target": 'Listener socket (e.g. "0.0.0.0:443" or "127.0.0.1:8080") and default backend URL.',
        trust_cloudflare_ips: "true trusts official Cloudflare IPv4/IPv6 origin-pull CIDRs automatically. Defaults to false.",
        trusted_proxies: 'Trusted reverse-proxy / CDN CIDRs allowed to forward client IPs, default ["127.0.0.1/32", "::1/128"].',
        real_ip_header: 'Optional outer CDN client-IP header such as "CF-Connecting-IP", "Ali-CDN-Real-IP" or "EO-Connecting-IP".',
      },
      "[tls]": {
        acme_enabled: "true issues and renews Let's Encrypt HTTPS certificates automatically on standalone :443. Defaults to false.",
        acme_domains: 'Public domains for single-site setups, e.g. ["example.com", "www.example.com"]. Exact [[sites]] domains are added automatically.',
        "acme_email, http_redirect_bind": 'Optional contact email and HTTP :80 redirect socket ("0.0.0.0:80" or "off").',
        "cert_file, key_file": "Optional manual PEM certificate chain and private key paths.",
      },
      "[security]": {
        bypass_token: "Shared secret for X-Silkgate-Bypass. Use 24–256 visible ASCII characters. Leave empty to disable.",
        protection_mode: '"enforce" applies rules. "observe" only logs decisions.',
        cookie_ttl_secs: "60–604800 seconds, default 14400.",
        spa_grace_secs: "Grace period after expiry, in seconds.",
        cookie_domain: 'Omit for this host only or set "example.com" to share pass cookies and cross-subdomain sdk.js signing.',
        auto_inject_sdk: "true injects sdk.js into <head> on top-level HTML pages in reverse-proxy mode and silkgate-nginx. Defaults to false.",
        api_sig_domains: 'Optional extra domains sharing sdk.js signing trust, e.g. ["api-other.com"].',
        strict_ip_binding: "true binds sessions to a subnet. Defaults to false.",
        exempt_static_assets: "true exempts non-navigation static media under /*. Defaults to true.",
        verify_rate_limit_per_min: "0 disables the subnet cap. Maximum 10000.",
        "allow_ips, deny_ips": 'IP or CIDR lists, e.g. ["192.0.2.0/24"].',
      },
      "[logging]": {
        event_log: 'Send JSONL logs to "file" or "stdout". Defaults to "off".',
        "scope, detail": 'scope selects "security" (default), "blocked" or "all"; detail selects "minimal", "standard" (default) or "forensic".',
        file: "Local log path, default ./data/events.jsonl (0600 permissions).",
        "max_file_size_mb, max_files, compress_rotated": "0–1024 MB per file (default 10; 0 for external logrotate), 1–30 backups (default 5), and background .gz compression (default true).",
        "redact_sensitive_query, propagate_request_id": "Mask secret query params (default true) and forward X-Request-Id headers upstream (default false).",
        "exclude_health_checks, exclude_static_assets, exclude_paths": "Skip routine probes/static media or specific path patterns on normal passes.",
      },
      "[[sites]]": {
        host: 'Enter a domain such as "blog.example.com" or "*.example.com". Leave out the protocol, port and path.',
        target: "Enter the backend’s HTTP or HTTPS URL, or a local socket address such as unix:///run/app.sock.",
        "cert_file, key_file": "For HTTPS, SilkGate uses SNI to select this site’s certificate. Supply the paths to both the PEM certificate chain and private key, or omit both.",
      },
      "[[routes]]": {
        host: 'Limit this rule to a domain such as "chat.example.com" or a wildcard such as "*.example.com". Omit this field to match all domains.',
        pattern: 'First match wins. Put "/login*" before "/*".',
        level: '"silent", "checkbox" or "exempt". Omit both options below for "exempt".',
        session_rpm: "1–100000 requests per session per minute. Omit for unlimited.",
        require_dynamic_sig: "true requires sdk.js signatures. Defaults to false.",
      },
      "[bots]": {
        "seo_engines, social_previews, ai_search, ai_coding, ai_training, spoofed_bots": 'Set each to "allow", "challenge" or "deny".',
        "social_preview_rpm, ai_coding_rpm": "Per subnet per minute. Defaults are 12 and 10 respectively.",
        auto_sync_official_feeds: "true refreshes official IP ranges in the background.",
        emit_content_signals: "true emits a Content-Signal HTTP header matching your crawler policies. Defaults to false.",
        feed_refresh_secs: "Refresh interval in seconds, default 43200.",
      },
      "[geoip]": {
        "asn_db_file, country_db_file": "Paths to local .mmdb files.",
        "target_countries, non_target_action": 'Target ISO codes like ["CN", "HK"] follow existing route and network rules while non_target_action sets "escalate", "deny" or "none" for other countries.',
        "escalate_countries, deny_countries": 'Per-country ISO overrides such as ["US", "DE"] for checkbox verification or HTTP 403 blocks.',
        escalate_datacenter_asn: "true requires a click on silent routes for cloud networks.",
        "escalate_asns, deny_asns": "Numeric lists such as [24940] for checkbox and block rules respectively.",
      },
      "[challenge]": {
        contact_email: "Optional support address.",
        legal_url: 'Site path such as "/privacy" or an HTTPS URL.',
        legal_label: "Omit for localized link text.",
      },
      "[gearbox]": {
        enabled: "true enables adaptive verification. Defaults to false.",
        sensitivity: '"relaxed", "balanced" (default) or "strict".',
      },
    },
  },
};
