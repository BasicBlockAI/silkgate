# Search Crawlers, GeoIP and Busy Servers

You want a new post to appear in search results. You might also want to stop a training crawler from downloading every post overnight. SilkGate has a separate rule for each. Start by checking the [visitor IP behind your CDN](/docs/modes#cdn), if you use one.

## How does SilkGate recognize a real crawler?

The name in `User-Agent` is supplied by the visitor. For search crawlers, SilkGate can look up the domain belonging to the IP address, check that it belongs to the provider, then check that the domain points back to the same IP. This two-way check is called **FCrDNS**. A match against a verified list of IP ranges can also confirm identity.

These are the starter rules on protected paths in Enforce. Observe records what would happen.

| Visitor | Default behavior |
| --- | --- |
| Verified Googlebot, Bingbot and Baiduspider | `seo_engines = "allow"` lets them read public pages for indexing. |
| Verified AI search, such as OAI-SearchBot | `ai_search = "allow"` lets it retrieve pages for answers. |
| Link previews in WeChat or Slack | `social_previews = "allow"` with 12 requests a minute per network. |
| AI readers and coding assistants | `ai_coding = "challenge"` asks for verification. If allowed, the limit is 10 a minute per network. |
| Recognized training crawlers, such as GPTBot and ClaudeBot | `ai_training = "deny"` returns `403`. |
| A claimed search crawler that fails identity checks | `spoofed_bots = "deny"` returns `403`. Check DNS and proxy settings if you expected a real crawler. |

### Optional address list updates

If a search provider's IPs change often or have no domain records, turn on automatic downloads in the existing `[bots]` section. This example checks every 12 hours.

```toml
[bots]
auto_sync_official_feeds = true
feed_refresh_secs = 43200
```

In **Policy Studio**, scan your app for `/robots.txt`, sitemaps and `/llms.txt`. Review the suggested exemptions before applying them. Only exempt files you want everyone to read. `emit_content_signals = true` optionally adds a `Content-Signal` header describing your choices if your app doesn't already provide one.

## Download GeoIP once, then look up addresses locally

1. In **Overview**, click **Download GeoIP DB** in the notice at the top. The VPS needs outbound HTTPS during download. No account or API key is required.
2. SilkGate checks and loads two `.mmdb` files. One maps an IP to a country. The other identifies its network by a number called an **ASN**.
3. Visit a page and inspect a new event. Lookups read the local files. If the files are missing, the site still runs without those labels.

### Country and regional rules

For a site serving selected regions, configure country rules under **Policy Studio → Region & country rules** (or edit `[geoip]` in `silkgate.toml`):

```toml
[geoip]
target_countries = ["CN", "HK", "MO", "TW"]
non_target_action = "escalate"
deny_countries = []
```

- **`non_target_action = "escalate"` (recommended):** Visitors in `target_countries` follow your existing route and network rules. On `silent` routes, browsers from other countries confirm once with a checkbox (so someone traveling abroad can still get in), and verified crawlers continue to follow `[bots]` rules.
- **Specific country overrides:** `escalate_countries` and `deny_countries` accept 2-letter ISO codes (`"US"`, `"DE"`, `"GB"` for the United Kingdom) and take priority over `non_target_action`. You can also toggle them under **Overview → Countries**.
- **Unidentified and private IPs:** When the country database isn't loaded—or the address is private, loopback or CGNAT—country rules leave the route unchanged. With the database loaded and a `target_countries` policy active, a public IP without country attribution gets a checkbox on `silent` routes rather than receiving `403`.
- **What stays unaffected:** Top-ordered `exempt` routes (such as payment webhooks), `allow_ips`, `X-Silkgate-Bypass`, Let's Encrypt validation checks and the Web Console are checked before country rules. Country blocks (`deny_countries` and `non_target_action = "deny"`) run before crawler checks, returning `403` to both browsers and crawlers from blocked countries unless listed in `escalate_countries`.

### Cloud datacenter ASNs

A student using a VPN can appear to be visiting from a cloud server. With ASN data and `escalate_datacenter_asn = true`, that signal alone changes a new visitor's `silent` check into a **one-click checkbox**. A separate `deny_asns` rule can block everyone on that network. Check who uses it before adding one.

## When to try overload protection

Leave experimental `[gearbox]` off on a quiet site. Consider it if a rush of new visitors repeatedly makes your app slow or causes server errors (`5xx`). Try the balanced setting first.

```toml
[gearbox]
enabled = true
sensitivity = "balanced"
```

SilkGate compares recent response times and errors with normal traffic. It skips streaming chat and WebSocket connections. Only when the backend struggles **and** new traffic surges does it temporarily ask new arrivals on `silent` routes to click. Existing passes keep working. After sustained recovery it returns to silent checks.
