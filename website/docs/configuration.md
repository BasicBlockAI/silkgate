# Route Recipes and Settings

Start in [Observe](/docs/onboarding). In **Policy Studio**, the visual builder and the `silkgate.toml` editor change the same file. Start with the routes below. You can look up the rest of the file when you need it.

## Which rule wins?

Read `[[routes]]` **from top to bottom and stop at the first match**. Put exemptions first, specific pages and APIs next, and `/*` last. If `/api/*` comes before `/api/webhook/*`, a Stripe callback matches the broad rule and never reaches its exemption.

| `level` | What happens in Enforce | Use it for |
| --- | --- | --- |
| `exempt` | Skip the browser check for **everyone** on this path. Your app still authenticates the caller. | Payment callbacks, mobile clients, feeds |
| `silent` | Check a new browser in the background. Ask for a click if needed. | Posts, homepages, browser APIs |
| `checkbox` | Ask for one click if the visitor hasn't passed this stronger check. | Login or checkout **pages** |

Use `pattern = "/login"` for a single page. `/api/mobile/*` includes `/api/mobile` and its children, such as `/api/mobile/orders`.

To limit a rule to one domain, add `host = "chat.example.com"`. Use `host = "*.example.com"` to match subdomains. Omit `host` to apply the rule to every domain. Requests with no matching rule use `silent`.

## Five recipes to copy

Choose **one** recipe and adapt the paths to your site. Keep your other configuration sections and any exemptions you need. Remove duplicate rules and end the list with a single `/*`.

In **Route simulator**, test a path that should match and one that should not. For a rule with `host`, include the domain, for example `chat.example.com/api/chat`.

### 1. Personal blog or documentation

A feed reader can't click a checkbox. Let it fetch `/rss.xml` directly. Change that to `/feed.xml` if that's where you publish updates.

```toml
[[routes]]
pattern = "/rss.xml"
level = "exempt"

[[routes]]
pattern = "/*"
level = "silent"
```

### 2. Streaming AI chat

Each session can start 30 requests a minute in this example. A reply sent in 200 pieces still counts as one request. Keep the page that opens the chat protected so the browser gets its pass.

```toml
[[routes]]
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

If the browser uses `fetch` and you need a fresh signature on every call, [install the SDK](/docs/api-shield) before adding `require_dynamic_sig = true` under `session_rpm`.

### 3. Login, checkout and payment callbacks

Ask for the click when a person **opens the page**, before they submit a form. The payment provider calls a different URL. Use the notification path from its dashboard and verify the signature in your backend.

```toml
[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/login"
level = "checkbox"

[[routes]]
pattern = "/checkout"
level = "checkbox"

[[routes]]
pattern = "/*"
level = "silent"
```

### 4. Website, app and mini-program on one domain {#shared-api}

If all three call `/api/orders`, a path rule applies to all three. Stay in Observe until your app supports separate paths or hosts. Changing a rule here doesn't rename your backend endpoints.

Here the app and mini-program use `/api/mobile/orders`. The website calls `/api/web/orders` from a page with the [signing script](/docs/api-shield). Keep checking login tokens for both.

```toml
[[routes]]
pattern = "/api/mobile/*"
level = "exempt"

[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/api/web/*"
level = "silent"
require_dynamic_sig = true
session_rpm = 60

[[routes]]
pattern = "/*"
level = "silent"
```

### 5. Multiple domains on one server {#multi-site}

Use `[[sites]]` to choose a backend for each domain. Use `host` in `[[routes]]` to limit a protection rule to selected domains. Both accept exact domains and patterns such as `*.example.com`.

In this example, only `chat.example.com` gets the webhook exemption. Each session can call its `/api/chat` endpoint 30 times per minute. Requests to `blog.example.com` skip those two rules and use the final `/*` rule.

You can add these sites and rules directly in the Web Console (**Policy Studio → Route rules** or **silkgate.toml**) and apply them immediately. If you edit `/etc/silkgate/silkgate.toml` on the server instead, run `sudo systemctl reload silkgate` to send `SIGHUP` without closing existing connections.

```toml
[[sites]]
host = "blog.example.com"
target = "http://127.0.0.1:3000"

[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"

[[routes]]
host = "chat.example.com"
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
host = "chat.example.com"
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

## Reading silkgate.toml

Most sites can leave the settings below alone. A single pair of brackets, like `[server]`, starts a section. Edit that section in place. Double brackets, like `[[routes]]`, start a new item each time. A line beginning with `#` is a comment.

The tables describe the Linux starter file. The installer uses `/var/lib/silkgate/data/` for its `./data/` paths. The standalone container listens on `0.0.0.0:8080` inside the container. The combined Nginx image keeps its configuration and data under `/var/lib/silkgate/`.

### `[server]` and `[tls]` · Connections

| Key | Starting value or purpose |
| --- | --- |
| `bind` | `127.0.0.1:8080` is the gateway’s address. |
| `target` | `http://127.0.0.1:3000` is your app. Also accepts `https://` or `unix:///run/app.sock`. |
| `unix_socket` | Optional local socket for incoming requests. |
| `preserve_host` | `true` keeps the domain the visitor requested. |
| `target_host` | Optional override for the domain sent to the app. Takes priority over `preserve_host`. |
| `target_sni` | Optional server name for an HTTPS backend, for example when connecting by IP. |
| `target_ca_cert_file` | Optional certificate authority file for a privately issued backend certificate. |
| `target_insecure_skip_verify` | `false` keeps backend certificate checks on. |
| `trusted_proxies` | `["127.0.0.1/32", "::1/128"]` trusts local proxies. Add only proxies or CDN origin-pull CIDRs you control. |
| `trust_cloudflare_ips` | `false`. Turn on to trust Cloudflare's published IPv4 and IPv6 edge CIDRs for visitor IP (`CF-Connecting-IP`) and scheme (active offline immediately, and refreshed when `bots.auto_sync_official_feeds = true`). Does not trust arbitrary `Forwarded`, `X-Forwarded-Host` or `X-Silkgate-TLS-*` headers. |
| `real_ip_header` | Optional visitor IP header for a [trusted CDN](/docs/modes#cdn), such as `"Ali-CDN-Real-IP"`, `"EO-Connecting-IP"`, or `"CF-Connecting-IP"` behind local Nginx. |
| `expose_identity_headers` | `false`. Turn on to send traffic type, session and available network details to the app in `X-Silkgate-*` headers. |

Leave `[tls]` alone when Nginx or Caddy handles HTTPS in front. When SilkGate [serves HTTPS directly on port `443`](/docs/#https), either enable built-in Let's Encrypt issuance or point to your own PEM files:

| `[tls]` key | Default and purpose |
| --- | --- |
| `acme_enabled` | `false`. Set to `true` on standalone `:443` to request and renew Let's Encrypt certificates automatically. Certificate updates do not require a restart. |
| `acme_domains` | `[]`. Public domains to certify on single-site setups (for example `["example.com", "www.example.com"]`). Exact public site domains in `[[sites]]` without manual certificates are included automatically. |
| `acme_email` | Unset. Optional ACME account contact address. Let's Encrypt no longer sends expiry reminder emails; check certificate status and remaining validity in the console. |
| `http_redirect_bind` | Unset. When `server.bind` listens on `:443` and `acme_enabled = true`, SilkGate binds `:80` on the same IP if available to answer `HTTP-01` checks and `308`-redirect configured HTTP hosts to HTTPS. Set an explicit `"0.0.0.0:80"` or `"off"` (port `443` alone still works via `TLS-ALPN-01` when public `:443` reaches SilkGate directly). |
| `acme_directory_url` | Unset (uses Let's Encrypt v2 production). Override for Let's Encrypt Staging or another RFC 8555 CA. |
| `acme_storage_dir` | Unset (uses `<data_dir>/acme` with `0700` directory and `0600` key/certificate permissions). |
| `cert_file`, `key_file` | Unset. Optional manual fallback PEM certificate chain and private key paths (take priority over ACME when both are set; also used for wildcard certificates). |

### `[[sites]]` · Domains, backends and certificates

Leave out `[[sites]]` if one backend serves everything. You also do not need it when [ForwardAuth](/docs/modes#forwardauth) lets Nginx, Caddy or Traefik choose the backend.

When SilkGate chooses the backend, add a `[[sites]]` block for each domain you want to map:

| Key | Purpose |
| --- | --- |
| `host` | A domain such as `"chat.example.com"` or a wildcard such as `"*.example.com"`. Leave out the protocol, port and path. |
| `target` | This domain's backend address. Accepts `http://`, `https://` or a local socket such as `unix:///run/app.sock`. |
| `preserve_host` | Optional. Set to `true` to preserve the visitor’s `Host` header. Defaults to `[server].preserve_host`. |
| `target_host` | Optional `Host` value to send to this backend. Takes priority over `preserve_host`. |
| `target_sni` | Optional TLS server name for an HTTPS backend. Set this if you connect by IP address or internal hostname and the backend expects a different TLS server name. |
| `cert_file`, `key_file` | Optional paths to this site's PEM certificate chain and private key for [direct HTTPS](/docs/#https-multi-site). Set both or leave both out. |

For `[[sites]]`, exact domains take priority over wildcards. If several wildcards match, the longest suffix wins. Domains with no matching entry use `[server].target`. HTTPS backends in `[[sites]]` share `[server]`'s `target_ca_cert_file` and `target_insecure_skip_verify` settings.

For direct HTTPS, SilkGate uses SNI to choose the site's certificate. Adding or updating certificate paths in the Web Console or replacing renewed certificate files (including `target_ca_cert_file`) and sending `SIGHUP` reloads certificates without dropping connections.

You can add, edit or remove `[[sites]]` entries and the default `[server].target` backend directly in the Web Console (**Policy Studio → Route rules → Domains and backends** or **Policy Studio → silkgate.toml**). Changes take effect immediately. Only listener ports (`bind`, `unix_socket`) and startup credential file paths require restarting SilkGate.

### `[admin]` · Web Console

- `enabled = true` makes the console available under the secret path on the site port. `default_locale = "auto"` follows the browser. You can choose `en` or `zh-CN`.
- `credentials_file` and `telemetry_file` default to `admin.cred` and `telemetry.json` beside the master key. `admin.cred` stores the login details (password hash only). `telemetry_file` saves cumulative totals, `24h` (`1m`) and `7d` (`1h`) global and per-site traffic trend bars, and the latest 200 events across restarts and upgrades. Statistics are normally written every 30 seconds when updated and on graceful shutdown; a sudden crash or forced termination can lose the latest unsaved updates.
- `auth_token` gives scripts full admin access. `metrics_token` only reads metrics and recent events. Both are unset. Use separate random values, 24–256 printable ASCII characters without spaces.

### `[security]` · Observe, browser passes and exceptions

**Keep `protection_mode = "observe"` explicit during setup.** The starter files set it. If you write your own file and omit the setting, SilkGate uses `enforce`.

| Key | Starting value and effect |
| --- | --- |
| `master_secret_file` | `./data/master.key`. Keep this private file across restarts so existing passes still work. |
| `cookie_name` | `__sg_pass` is the browser cookie that remembers verification. |
| `cookie_domain` | Unset. Only this host gets the cookie. Set a parent like `example.com` when trusted subdomains (such as `www.example.com` and `api.example.com`) share passes and `sdk.js` API signatures. |
| `api_sig_domains` | `[]`. Optional parent domains (such as `["example.com"]`) allowed to share `sdk.js` API signatures across subdomains without sharing the `__sg_pass` cookie. |
| `auto_inject_sdk` | `false`. On sites with `require_dynamic_sig = true`, reuses any `Content-Security-Policy` script `'nonce-...'` and skips injection when CSP disallows the SDK. Native reverse-proxy mode inserts `<script src="/__silkgate/sdk.js"></script>` before app `<script>` and `<base>` tags on uncompressed `200 OK` HTML navigations; `silkgate-nginx` inserts an absolute SDK URL before `</head>`. In external Caddy/Traefik `ForwardAuth`, add the `<script>` tag in your frontend template instead. |
| `cookie_ttl_secs` | `14400` (4 hours). Allowed range 60–604800 seconds. |
| `spa_grace_secs` | `300` (5 minutes) of extra time for eligible calls from idle pages. Range 0–3600. |
| `strict_ip_binding` | `false` lets phones change networks. `true` ties the pass to an IPv4 `/24` or IPv6 `/48` network. |
| `verify_rate_limit_per_min` | `0` disables a shared network limit on browser verification. For individual API limits use `session_rpm`. |
| `allow_ips` / `deny_ips` | Both `[]`. Allow or deny a specific address or range before route checks. A shared address affects everyone using it. |
| `bypass_token` | Unset. For your own server jobs, use a random 24–256 character printable ASCII secret without spaces. Send it in `X-Silkgate-Bypass`. SilkGate removes the header before forwarding. Never embed it in a public app. |

**Static files.** `exempt_static_assets = true` normally lets a page load common scripts, fonts and images under a plain `/*` without another check. This is for `GET` and `HEAD` subrequests. More specific rules or a quota or signature on `/*` take priority.

A reverse proxy can check if a “file” actually returns HTML or JSON. ForwardAuth only sees the request, and the combined image can serve plain files directly. For paid images or dynamic file URLs, turn this option off and exempt only public folders such as `/assets/*`.

### `[challenge]` · Help on the verification page

Leave all three fields unset to omit extra contact or legal links from the card footer. Add `contact_email` for support, `legal_url` for your privacy page and optionally `legal_label` for its link text. Without a custom label, the browser's language determines the wording.

### `[bots]` · Search and automated traffic

Choose `allow`, `challenge` or `deny` separately for each category. [See how crawler names are checked](/docs/bots-and-geoip).

| Keys | Defaults |
| --- | --- |
| `seo_engines`, `ai_search` | `allow` for verified search engines and AI search. |
| `social_previews`, `social_preview_rpm` | `allow`, 12 link previews per network per minute. |
| `ai_coding`, `ai_coding_rpm` | `challenge`. If allowed, 10 requests per network per minute. |
| `ai_training`, `spoofed_bots` | `deny` for recognized training crawlers and failed identity checks. |
| `emit_content_signals` | `false`. Optionally announce your choices in a `Content-Signal` response header. |
| `verified_bot_cidrs` | `[]`. Only add verified crawler address ranges. |
| `auto_sync_official_feeds` | `false`. Enable to fetch official address lists. |
| `feed_refresh_secs` | `43200` (12 hours), range 300–604800 seconds. |
| `feeds_cache_file` | `./data/bot-feeds-cache.json` keeps downloaded lists locally. |

Optional `[[bots.remote_feeds]]` entries start empty. Each needs a `name` and `url`. Set `target` to the intended crawler, such as `googlebot`. The default `verified_bots` applies to all supported verified identities, so only use sources you trust for that scope.

### `[geoip]` · Where requests come from

- `asn_db_file` uses `./data/silkgate-asn.mmdb` to identify the network operator. `country_db_file` uses `./data/silkgate-country.mmdb` for the country. Missing files skip those lookups.
- `escalate_datacenter_asn = true` can ask new cloud visitors for one click after the network database is installed.
- `escalate_asns` and `deny_asns` both start as `[]`. The first adds networks for click verification. The second blocks entire networks in Enforce.
- `target_countries = []` and `non_target_action = "none"` set regional defaults: when `non_target_action` is `"escalate"` or `"deny"`, `target_countries` must contain at least one 2-letter ISO code (for example `["CN", "HK", "MO", "TW"]`). Target countries follow existing route and network rules; `"escalate"` requires a checkbox on `silent` routes for other countries (while verified crawlers still follow `[bots]` rules), and `"deny"` returns `HTTP 403`.
- `escalate_countries` and `deny_countries` both start as `[]` (`ISO 3166-1 alpha-2` codes such as `["US", "DE"]`; use `"GB"` for the United Kingdom). The three country lists cannot overlap. Explicit `deny_countries` and `escalate_countries` take priority over `non_target_action` (so a country in `escalate_countries` receives a checkbox even when `non_target_action = "deny"`). Country rules leave the route unchanged when the country database is unavailable or the address is private, loopback or CGNAT; with the database loaded and a `target_countries` policy active, an unidentified public IP gets a checkbox on `silent` routes, even when `non_target_action = "deny"`.

### `[gearbox]` · Busy servers

This experimental feature starts with `enabled = false` and `sensitivity = "balanced"`. Other choices are `relaxed` and `strict`. Consider enabling it if new visitor spikes repeatedly coincide with slow responses or server errors.

### `[logging]` · Request logs and export {#logging}

`event_log = "off"` disables request logging while leaving **Overview** trend charts (`1h / 6h / 24h / 7d`) and the latest 200 events in **Live Inspector** active. Set `event_log = "file"` to write rotating JSONL logs on disk (searchable and exportable as CSV or JSONL under **Live Inspector → Disk audit logs**), or `"stdout"` for container log collectors.

Each console search displays up to 150 records and each export downloads up to 5,000, scanning at most 64 MiB of decompressed data. If an old `.gz` backup is damaged, readable records are still returned with a warning that the results are incomplete.

| Key | Default and purpose |
| --- | --- |
| `event_log` | `"off"`. Choose `"file"` for local rotating files or `"stdout"` for standard output. |
| `scope` | `"security"` logs challenges, blocks and origin `5xx` errors. Use `"blocked"` for blocks and `5xx` only, or `"all"` to include passed browser visits, exempt routes and `ForwardAuth` checks in the access log; the `exclude_*` settings still apply. |
| `detail` | `"minimal"` records core status and timings; `"standard"` (default) adds client IP, country/ASN, domain, method, path, upstream status, byte counts and user agent; `"forensic"` adds `request_id`, query string, `Referer`, protocol/TLS tier and `session_tag` (groups records from one session without logging raw cookies). |
| `file` | `"./data/events.jsonl"` (`0600` permissions). |
| `max_file_size_mb` | `10` (range `0`–`1024` MiB). Set `0` when external `logrotate` manages rotation (`systemctl reload silkgate` or `SIGHUP` reopens the file without dropping connections). |
| `max_files` | `5` (range `1`–`30` rotated backup files kept beside the active `.jsonl` file). |
| `compress_rotated` | `true` compresses rotated backups to `.1.gz` … `.N.gz` in the background. The Web Console searches both active `.jsonl` and `.gz` backups directly. |
| `redact_sensitive_query` | `true` masks sensitive query values (`token`, `key`, `secret`, `password`, `code`, `jwt`, `sig`, `auth`) as `[REDACTED]` before writing. |
| `propagate_request_id` | `false`. Turn on to forward trusted incoming `X-Request-Id` headers (or generate a fresh one) to your backend and response headers so gateway and app logs match 1:1. |
| `exclude_health_checks` | `true` skips `/__silkgate/healthz` and valid `X-Silkgate-Bypass` probes on normal passes. |
| `exclude_static_assets` | `false`. Turn on with `scope = "all"` to skip normal `200` passes on static files (`.js`, `.css`, images, fonts). |
| `exclude_paths` | `[]`. Optional path patterns (such as `["/healthz", "/metrics", "/internal/*"]`) omitted from normal pass logs. |

### `[alerts]` · Webhook & email notifications {#alerts}

`enabled = false` turns off anomaly notifications. When turned on, SilkGate checks traffic counters, API blocks, failed console logins, and certificate status in the background every 10 seconds without adding work to visitor requests. You can configure webhook bots, SMTP email (with 1-click provider presets), custom per-domain/path rules, and live test messages under **Policy Studio → Advanced settings → Anomaly alerts (webhook & email)**.

Webhook and SMTP email can be used independently or together. With `format = "auto"`, SilkGate recognizes Feishu/Lark, DingTalk, WeCom, Slack, Discord and Telegram URLs automatically, or falls back to a standard JSON payload for custom endpoints. Official bot domains require `https://` and a public IP, and SMTP refuses plaintext password authentication over public networks; cloud metadata addresses (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) are always blocked.

| Key | Default and purpose |
| --- | --- |
| `enabled` | `false`. Master switch for background alert checks (`SILKGATE_ALERTS_ENABLED=true` in containers). Requires an active `webhook_url` (with `webhook_enabled = true`) and/or `[alerts.email] enabled = true`. |
| `webhook_enabled` | `true`. Pause or resume webhook delivery without removing `webhook_url` or `secret`. |
| `webhook_url` | Unset (or `SILKGATE_ALERT_WEBHOOK_URL`). Destination URL. For Telegram, include `chat_id` in the query string: `https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>` (optional `&message_thread_id=<ID>`). |
| `secret` | Unset (or `SILKGATE_ALERT_SECRET`). `1`–`256` printable ASCII characters without spaces. Computes Feishu's body signature, DingTalk's query `&timestamp=&sign=`, or `X-Silkgate-Timestamp` + `X-Silkgate-Signature: sha256=<hex>` (`HMAC-SHA256` over `<timestamp>.<body>`) for generic webhooks. Masked when viewing `silkgate.toml` in the console. |
| `format` | `"auto"`. Override with `"generic"`, `"feishu"`, `"dingtalk"`, `"wecom"`, `"slack"`, `"discord"` or `"telegram"` when routing through a custom relay domain. |
| `locale` | `"auto"` (uses `admin.default_locale`, or Chinese for Feishu/DingTalk/WeCom and English otherwise). Override with `"en"` or `"zh-CN"` for both webhook and email messages. |
| `cooldown_secs` | `900` (15 minutes, range `60`–`86400`). Minimum interval before repeating an active alert for the same event and domain or rule. |
| `origin_5xx_per_min` | `10` (range `0`–`100000`). Alert when upstream `5xx` or origin connection failures reach this count per minute. Set `0` to disable. |
| `blocked_403_per_min` | `60` (range `0`–`1000000`). Alert when enforced `HTTP 403` hard blocks (IP/country/crawler blocks, failed proofs, unverified API calls) reach this count per minute. Excludes normal `silent` and `checkbox` browser checks so traffic spikes on popular pages do not trigger false alarms. Set `0` to disable. |
| `api_abuse_per_min` | `30` (range `0`–`1000000`). Alert when enforced `HTTP 429` session rate-limit hits and rejected `X-Silkgate-Sig` requests reach this count per minute. Set `0` to disable. |
| `admin_login_failed_per_min` | `5` (range `0`–`10000`). Alert when failed Web Console password or Bearer token attempts reach this count per minute. Set `0` to disable. |
| `block_spike_per_min` | `0` (range `0`–`1000000`). Optional legacy floor combining blocked and challenged requests (`0` = disabled by default). |
| `cert_expiry_days` | `14` (range `0`–`60`). Warn when a standalone TLS certificate (Let's Encrypt ACME or manual PEM) has this many days or fewer remaining. Repeated ACME renewal errors still trigger an alert even when this is `0`. |
| `notify_resolved` | `true`. Send a `[Resolved]` message once an active alert clears across 3 consecutive checks (~30 seconds). |

**`[alerts.email]` · Direct SMTP email channel.** Sends multipart plain-text and HTML alert cards directly over SMTP (`SILKGATE_ALERT_SMTP_HOST`, `SILKGATE_ALERT_SMTP_USER`, `SILKGATE_ALERT_SMTP_PASSWORD`, `SILKGATE_ALERT_EMAIL_TO` also supported):

| Key | Default and purpose |
| --- | --- |
| `enabled` | `false`. Enable outbound SMTP email alerts (automatically enabled when `SILKGATE_ALERT_EMAIL_TO` and `smtp_host` are set). |
| `smtp_host`, `smtp_port` | `smtp_host` unset, `smtp_port = 465` (`1`–`65535`). Hostname or IP of the SMTP server (for example `smtp.gmail.com`, `smtp.qq.com`, `smtp.163.com`, `smtp.exmail.qq.com`, `smtp.qiye.aliyun.com`, `smtp.feishu.cn`). |
| `tls` | `"implicit_tls"` (port `465` SSL/TLS). Also accepts `"starttls"` (port `587` mandatory TLS upgrade) or `"none"` (restricted to loopback and private network mail relays). |
| `username`, `password` | Unset. Optional `AUTH PLAIN` / `AUTH LOGIN` credentials (`password` is masked in `silkgate.toml` views and wiped from memory on reload; QQ Mail, 163 Mail, Feishu Mail and Gmail require an app authorization code). |
| `from`, `from_name` | Optional. `from` defaults automatically to `username` whenever `username` is an email address; `from_name` defaults to `"SilkGate"`. |
| `to` | `[]`. `1`–`16` recipient email addresses (for example `["ops@example.com", "oncall@example.com"]`). |

**`[[alerts.rules]]` · Custom per-domain & path rules.** Up to `32` optional entries for high-value endpoints (such as `/api/sms/*` or `/login*`) or individual domains:
- `name` (`1`–`80` chars) and `enabled` (`true` by default).
- `signal`: `"api_abuse"`, `"origin_5xx"`, `"blocked_403"`, `"rate_limit_429"`, `"dynamic_sig_403"`, or `"challenge_spike"`.
- `host` (optional exact domain or `"*.example.com"` wildcard) and `path` (optional path or prefix ending with `*`, such as `"/api/sms/*"`; omit to match all).
- `window_secs` (`60` for 1 minute or `300` for 5 minutes), `threshold` (`1`–`1000000`), optional `cooldown_secs` (`60`–`86400`), and `channels` (`"all"`, `"webhook"`, or `"email"`).

### `[[routes]]` · Optional controls

Each rule needs `pattern` and `level`.

Add `host = "chat.example.com"` to apply it to one domain. Use `"*.example.com"` for subdomains, or omit `host` to match every domain.

For `silent` and `checkbox`, `session_rpm` allows 1–100,000 requests per session per minute on that rule. Omit it for no quota. `require_dynamic_sig` defaults to `false`. Leave both `session_rpm` and `require_dynamic_sig` out of `exempt` rules.
