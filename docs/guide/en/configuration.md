# Configure and deploy SilkGate

English | [简体中文](../zh-CN/configuration.md)

New here? [Install and check the gateway first](overview.md). This guide covers [pre-Enforce exemptions](#exemptions), [systemd](#systemd), [Nginx](#nginx), [direct HTTPS](#https), [Docker](#docker), [region & country rules](#countries) and [traffic trends & request logs](#logs).

See the [configuration reference](../../../website/docs/configuration.md) for every `silkgate.toml` field and five examples: blogs, AI chat, login and payment callbacks, web and mobile clients, and multiple domains. The [starter configuration](../../../deploy/silkgate.example.toml) includes comments explaining the settings.

<a id="exemptions"></a>

## Before you enable Enforce

Stay in **Observe** (`protection_mode = "observe"`). Use your site, trigger a test callback and wait for scheduled jobs. Open **Live Inspector → Observed**. Expand any known non-browser callback and select **Exempt path** to pin its exact path to the top of `[[routes]]`. Without an exemption, non-browser callers receive `403 JSON` (`{"error":"silkgate_verification_required"}`) once Enforce is turned on.

| Caller | What to check | What your app still checks |
| --- | --- | --- |
| Stripe, Alipay, WeChat Pay or GitHub | The actual notification URL, e.g. `/api/webhook/stripe` | Provider signature |
| App or WeChat mini-program | A dedicated prefix such as `/api/mobile/*` above `/api/*` and `/*` | User token |
| Partner script | `/api/partner/*`, or a dedicated fixed IP in `allow_ips` | API key and permissions |
| Monitor or server job | `/healthz` or a server-only `X-Silkgate-Bypass` secret | Access to private data |
| Feed reader | Your actual `/rss.xml` or `/feed.xml` address | Only public posts are returned |

Routes match **from top to bottom and stop at the first match**: put `exempt` paths first, specific protected pages and APIs next, and `/*` last. Keep the homepage protected if it calls protected browser APIs.

Before requiring single-use API signatures (`require_dynamic_sig = true`), load `/__silkgate/sdk.js`—either by enabling `auto_inject_sdk = true` under `[security]` (reverse-proxy mode and `silkgate-nginx`) or by placing `<script src="/__silkgate/sdk.js"></script>` before your app scripts in `<head>`. If your frontend and API use different subdomains (such as `www.example.com` and `api.example.com`), configure `cookie_domain` or `api_sig_domains` too (see [`website/docs/api-shield.md`](../../../website/docs/api-shield.md)).

## Deployment commands

<a id="systemd"></a>

### Linux systemd service

On first run, [`install.sh`](../../../website/public/install.sh) registers [`silkgate.service`](../../../deploy/silkgate.service) and creates `/etc/silkgate/silkgate.toml` from [`silkgate.example.toml`](../../../deploy/silkgate.example.toml). Point `target` at your running app. For direct HTTPS, prepare certificate permissions below before starting.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

Changes saved in the Web Console take effect immediately. If you edit the configuration file on the server, including `[[sites]]`, or install renewed certificates, run the following command to check and reload the configuration without closing existing connections:

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate
```

If you change `bind` or switch the listener from HTTP to HTTPS, run `sudo systemctl restart silkgate`.

<a id="nginx"></a>

### Nginx on the same VPS

Test `curl -i http://127.0.0.1:8080/` first. If your app already uses `8080`, set SilkGate's `bind = "127.0.0.1:18080"` and forward Nginx to `18080` while leaving your app on `8080`.

Back up your active site file, then update `location /` inside your HTTPS `server { }` block (standard HTTP, JSON, and streaming `SSE` sites do not need to edit `/etc/nginx/nginx.conf`):

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffering off;

    proxy_set_header Host              $http_host;
    proxy_set_header X-Forwarded-Host  $http_host;
    proxy_set_header Forwarded         "";
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_set_header X-Silkgate-TLS-Ciphers $ssl_ciphers;
    proxy_set_header X-Silkgate-TLS-Curves  $ssl_curves;
    proxy_set_header X-Silkgate-HTTP-Proto  $server_protocol;
    proxy_set_header X-Silkgate-TLS-Peer    $remote_addr;
}
```

If your site also uses WebSockets, define `map $http_upgrade $connection_upgrade { default upgrade; '' ''; }` once at the top of the same site file (outside `server { }`, when included directly inside `http { }`) and replace `Connection "";` above with `Upgrade $http_upgrade;` and `Connection $connection_upgrade;`.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

For several domains, point each site's Nginx `server` block at `http://127.0.0.1:8080`. Then use `[[sites]]` to map each domain to its backend.

If you want Nginx to keep routing requests to your backends, run `silkgate init --nginx` to generate a ForwardAuth example. For Caddy or Traefik, use `silkgate init --caddy` or `silkgate init --traefik`. Forward the secret console path to SilkGate too.

In either setup, add `host = "chat.example.com"` to a `[[routes]]` entry when the rule should apply only to that domain. See the [deployment guide](../../../website/docs/modes.md#multi-site).

<a id="https"></a>

### Direct HTTPS on port 443

When port `443` is free and public HTTPS traffic reaches SilkGate directly, open TCP `443` (and `80` if you want `HTTP-01` + automatic `http://` → `https://` redirects; port `443` alone still works via `TLS-ALPN-01`). You can enable built-in Let's Encrypt issuance without Certbot:

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

Or copy existing PEM certificate and private key files so the unprivileged `silkgate` service user can read them (`0644` / `0600`) and set `cert_file` and `key_file` under `[tls]` instead:

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

For manually managed certificates, repeat the copy commands and run `sudo systemctl reload silkgate` after each renewal; built-in Let's Encrypt renews and reloads certificates automatically. Then [validate and start the service](#systemd).

To add another HTTPS domain, create a `[[sites]]` entry with its `host` and `target`. With `acme_enabled = true`, SilkGate automatically certifies exact public `[[sites]]` domains and selects certificates via SNI; for wildcard domains or custom certificates, set `cert_file` and `key_file` on that site.

<a id="docker"></a>

### Docker and Compose

**Existing Nginx service in Compose.** Replace only `image: nginx:…` with `ghcr.io/basicblockai/silkgate-nginx:latest` and persist `/var/lib/silkgate` (see [`deploy/compose.nginx.yaml`](../../../deploy/compose.nginx.yaml)):

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

```bash
docker compose up -d web
docker compose logs web
docker compose exec web silkgate nginx healthcheck
```

**Standalone container with the app on the Linux host.** Host networking lets SilkGate reach a backend bound to `127.0.0.1`; the two volumes persist Web Console policy edits and credentials across container updates:

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest
docker logs silkgate
```

For containerized backends on a shared Compose network, see [`deploy/compose.yaml`](../../../deploy/compose.yaml) and [`deploy/silkgate.container.toml`](../../../deploy/silkgate.container.toml). Use the secret path from the startup log to [sign in and verify traffic](overview.md), or consult [`website/docs/faq.md`](../../../website/docs/faq.md) if anything fails.

<a id="countries"></a>

## Region and country rules

If your site mainly serves selected regions, open **Policy Studio → Region & country rules**, download the offline GeoIP database with one click if it isn't installed yet, and choose **Target regions default · others 1-click**:

- **Target regions (`target_countries`):** Pick a preset such as `CN + HK/MO/TW` or search by country name or 2-letter ISO code. Visitors in target regions follow your route rules, while browsers elsewhere (and public IPs without country attribution) confirm once with a checkbox on `Silent` routes instead of receiving `403`.
- **Set a rule for one country (`escalate_countries` / `deny_countries`):** Specific country rules take priority over the regional default, and you can toggle them from **Overview → Countries** or **Live Inspector**. Checkbox escalation preserves `[bots]` rules for verified crawlers, whereas country blocks (`deny_countries` and `non_target_action = "deny"`) run before crawler checks and return `403` to crawlers from blocked countries too. Top `exempt` routes, `allow_ips`, `X-Silkgate-Bypass` and ACME validation checks keep their exemptions. See [`website/docs/bots-and-geoip.md`](../../../website/docs/bots-and-geoip.md).

<a id="logs"></a>

## Traffic trends and request logs

**Overview** keeps `1h`, `6h`, `24h` and `7d` traffic bars (for all traffic and per configured domain) in `telemetry.json` inside SilkGate's data directory (`0600`), so restarting or upgrading SilkGate does not reset your charts. Clicking a bar searches retained request logs for that time range under **Live Inspector → Disk audit logs**.

Request logging is off by default (`event_log = "off"`). To retain history beyond the latest 200 events, open **Policy Studio → Advanced settings → Request Audit & Event Logs (JSONL)** and choose **Rotating local file (.jsonl / .gz)**:

- **Recorded requests (`scope`):** Start with `security` (challenges, blocks and origin `5xx`), or switch to `all` to include passed browser visits, exempt routes and `ForwardAuth` checks too (`exclude_*` rules such as health-check skipping still apply).
- **Rotation and retention:** By default SilkGate rotates at `10 MiB` and keeps `5` `.gz`-compressed backups (`~60 MiB` before compression; compressed size depends on the log contents). If you prefer host `logrotate`, set `max_file_size_mb = 0` and run `sudo systemctl reload silkgate` in `postrotate`.
- **Search and export:** Filter by time window, domain, IP, path or status under **Live Inspector → Disk audit logs** and export matching rows as CSV or JSONL. Sensitive URL parameters such as `token`, `key` and `code` are masked automatically before writing. See [`[logging]` in the configuration reference](../../../website/docs/configuration.md) for every option.

To receive notifications when origin `5xx` errors spike, `HTTP 403` blocks or API rate-limit rejections surge, failed console logins occur, or a standalone TLS certificate is nearing expiry, open **Policy Studio → Advanced settings → Anomaly alerts (webhook & email)**. Configure a Feishu/Lark, DingTalk, WeCom, Slack, Discord, Telegram, or custom JSON webhook and/or direct SMTP email (with 1-click provider presets and optional custom per-domain/path rules), then click **Send test alert** or **Send test email** to verify delivery. See [`[alerts]` in the configuration reference](../../../website/docs/configuration.md#alerts).
