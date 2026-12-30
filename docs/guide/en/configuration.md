# Configure and deploy SilkGate

English | [简体中文](../zh-CN/configuration.md)

New here? [Install and check the gateway first](overview.md). This guide covers [pre-Enforce exemptions](#exemptions), [systemd](#systemd), [Nginx](#nginx), [direct HTTPS](#https) and [Docker](#docker).

For the **single authoritative `silkgate.toml` field-by-field reference and five route templates** (personal blog, streaming AI chat, login/checkout with webhooks, web + mobile app sharing a domain, and multi-domain virtual hosts), see [`website/docs/configuration.md`](../../../website/docs/configuration.md) and the commented starter template [`deploy/silkgate.example.toml`](../../../deploy/silkgate.example.toml).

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

Routes match **from top to bottom and stop at the first match**: put `exempt` paths first, specific protected pages and APIs next, and `/*` last. Keep the homepage protected if it calls protected browser APIs. For browser endpoints requiring single-use signatures (`require_dynamic_sig = true`), add `<script src="/__silkgate/sdk.js"></script>` before your app bundle in `<head>` (see [`website/docs/api-shield.md`](../../../website/docs/api-shield.md)).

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

Console edits apply immediately without restarting. After manual edits on disk (including adding `[[sites]]` virtual hosts) or certificate renewals, validate and reload without dropping open connections:

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate
```

Changing `bind` or enabling HTTPS on a previously plain-HTTP listener requires `sudo systemctl restart silkgate`.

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

If one server hosts multiple domains, you can either map each domain to its backend under `[[sites]]` (while pointing each Nginx `server` block to `http://127.0.0.1:8080`) or keep Nginx's upstream routing with `silkgate init --nginx` (`--caddy` / `--traefik`) and scope per-domain rules via `[[routes]] host = "chat.example.com"` (see [`website/docs/modes.md`](../../../website/docs/modes.md)).

<a id="https"></a>

### Direct HTTPS on port 443

When port `443` is free, open TCP `443` (and `80` if using HTTP ACME validation) in your firewall. Copy your certificate and private key so the unprivileged `silkgate` service user can read them:

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

Update the existing `[server]` and `[tls]` entries in `/etc/silkgate/silkgate.toml`:

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

Then [validate and start the service](#systemd). To serve multiple domains on `:443` with separate certificates, add `cert_file` and `key_file` inside `[[sites]]` entries (selected automatically via TLS SNI). After each certificate renewal, repeat the `install` commands and run `sudo systemctl reload silkgate`.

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
