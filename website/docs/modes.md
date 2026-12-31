# Where SilkGate Fits on Your Server

Start with the program that receives visitors today. If one Nginx rule already sends everything to your app, use the [Nginx quickstart](/docs/#nginx). You can keep your domain, certificates and app code.

## One app behind Nginx

```text
Browser -> Nginx :443 -> SilkGate :8080 -> App :3000
```

Nginx accepts HTTPS and hands the request to SilkGate. SilkGate connects to `target`, the address that used to be in `proxy_pass`. Never point `target` at the public domain if that would send the same request back to Nginx in a loop.

If Nginx has separate locations for `/api/` and `/`, changing just `/` leaves the API on its old path. Check both. If they have different backends, consider ForwardAuth below.

## Docker and Compose {#containers}

| Current setup | What to use |
| --- | --- |
| Compose already runs Nginx | [Swap the image](/docs/#docker) to `ghcr.io/basicblockai/silkgate-nginx:latest`. It adds checks to a runtime copy. Your original Nginx files keep routing the site. |
| App listens on the Linux host’s `127.0.0.1` | Use the standalone [host network command](/docs/#docker). The gateway can reach that same address. |
| App runs as Compose service `app` | Put both services on the same Compose network. Use the service name and **container** port, e.g. `http://app:3000`. Inside a normal container, `127.0.0.1` points to that container alone. |

For example, add this service under `services:` alongside `app`, and merge the volume names into the top-level `volumes:`. The app must listen on its container network interface. This example publishes the gateway only to the VPS, for local testing.

```yaml
services:
  silkgate:
    image: ghcr.io/basicblockai/silkgate:latest
    environment:
      SILKGATE_TARGET: http://app:3000
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - sg-config:/etc/silkgate
      - sg-data:/var/lib/silkgate/data
volumes:
  sg-config:
  sg-data:
```

```bash
docker compose up -d silkgate
docker compose logs silkgate
curl -i http://127.0.0.1:8080/
```

If a separate Nginx container joins that network, use `proxy_pass http://silkgate:8080;`. SilkGate may see a container or bridge address even with host Nginx. Check the address in console diagnostics and trust only the proxy you control.

## No Nginx and port 443 is free

```text
Browser -> SilkGate :443 -> App :3000
```

SilkGate handles HTTPS directly. [Enable built-in Let's Encrypt issuance (`acme_enabled = true`) or install your own certificate](/docs/#https) and keep the app port private. SilkGate can also reach an HTTPS backend or a local socket such as `unix:///run/app.sock`.

## Multiple domains on one server {#multi-site}

One SilkGate service can protect several domains. Choose a setup based on which program handles HTTPS and sends requests to your apps:

| Current setup | How requests reach the app | What to configure |
| --- | --- | --- |
| **Nginx or Caddy handles HTTPS** | Forward each site to `http://127.0.0.1:8080` and keep the visitor's `Host`. | Add `[[sites]]` entries with `host` and `target`. Add `host` to any `[[routes]]` rule that should apply to selected domains. |
| **SilkGate handles HTTPS on port `443`** | SilkGate chooses the certificate and sends the request to the domain's backend. | Enable `acme_enabled = true` under `[tls]` (automatically certifies exact public `[[sites]]` domains), or set manual `cert_file` and `key_file` paths. |
| **ForwardAuth or `silkgate-nginx`** | Nginx, Caddy or Traefik keeps serving files and choosing backends. | Leave out `[[sites]]`. Add `host = "chat.example.com"` to protection rules for that domain. |

The first setup also works with proxy sites managed through 1Panel or aaPanel. In Nginx, keep `proxy_set_header Host $http_host;` as shown in the [quickstart](/docs/#whole-site).

For direct HTTPS, `[tls]` is optional if a site already has certificate files. If `[tls]` is unset, SilkGate uses the first `[[sites]]` entry with both files as its default certificate.

```toml
[[sites]]
host = "blog.example.com"
target = "http://127.0.0.1:3000"

[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"

[[routes]]
host = "chat.example.com"
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

- **Choosing a backend:** An exact domain such as `"chat.example.com"` takes priority over a wildcard. If several wildcards match, the one with the longest suffix wins. If no `[[sites]]` entry matches, SilkGate uses `[server].target`. Protection rules in `[[routes]]` still run from top to bottom and stop at the first match.
- **Choosing a certificate:** For direct HTTPS, a wildcard certificate for `*.example.com` covers `chat.example.com`. It does not cover `a.b.example.com` or `example.com`. If a request arrives on a TLS connection configured for a different certificate, SilkGate returns `HTTP 421`. The browser can retry using a separate connection.
- **Sharing verification across subdomains:** By default, visitors verify separately on `www.example.com` and `chat.example.com`. If you trust every subdomain under `example.com`, add `cookie_domain = "example.com"` to your existing `[security]` section to share both the pass cookie and [`sdk.js` API request signatures](/docs/api-shield#cross-subdomain) across those sites and `api.example.com`. Keep your current `protection_mode` unless you also intend to change how SilkGate handles traffic:

```toml
[security]
protection_mode = "observe"
cookie_domain = "example.com"
```

Leave `cookie_domain` unset if any subdomain belongs to an untrusted user or service. Other domains served by the same SilkGate instance keep separate cookies. For example, `other-site.org` does not share the `example.com` cookie.
- **Applying site changes:** Add or edit sites and per-domain rules directly in the Web Console (**Policy Studio → Route rules** or **silkgate.toml**); changes apply immediately without dropping connections. If you edit `/etc/silkgate/silkgate.toml` on the server instead, run `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`.

## Keep multiple backends with ForwardAuth {#forwardauth}

Suppose Nginx serves a Vue build, sends `/api/` to FastAPI and `/blog/` to another app. ForwardAuth lets it ask SilkGate “can this request go through?” at `/__silkgate/auth`. The existing proxy still picks the app and carries the response, including live chat.

Run **one** command for your proxy. It prints a sample and leaves your files alone.

```bash
silkgate init --nginx
silkgate init --caddy
silkgate init --traefik
```

1. Replace the example's domain, ports and app addresses. Keep `/__silkgate/` and the other generated verification routes separate from protected pages.
2. Keep the generated host headers. Nginx sends the visitor's domain with `proxy_set_header X-Original-Host $host;`. Caddy and Traefik send `X-Forwarded-Host` and remove `Forwarded`. Rules with `host` need this domain to match correctly. Missing required host information or conflicting host headers cause a `403`.
3. Route the [secret console path](/docs/#partial) directly to SilkGate, or use the SSH tunnel.
4. Preserve `Set-Cookie` on the way back to the browser. Caddy's `forward_auth` copies headers to the app. Use a full reverse proxy chain if you need automatic pass renewal with Caddy.
5. Test and reload the proxy. Open both a page and an API through it, then check the [console](/docs/onboarding).

## Cloudflare, Alibaba Cloud or Tencent Cloud CDN {#cdn}

You can keep Cloudflare, Alibaba Cloud CDN or Tencent EdgeOne in front of SilkGate:

- **How browser passes work behind a CDN:** When a CDN or reverse proxy terminates HTTPS in front, SilkGate checks pass cookies against the browser HTTP headers available to it instead of the CDN edge node's TLS handshake. Browser WASM verification, Checkbox fallback, per-session rate limits (`session_rpm`), cross-subdomain `sdk.js` signing and country rules continue to work.
- **Caching rules:** Requests served directly from a CDN cache never reach SilkGate. Bypass shared CDN caching for pages that require verification, protected APIs and personalized responses. Do not force-cache `/__silkgate/*` or the console path; preserve SilkGate's own `Cache-Control` headers.

To let SilkGate identify each visitor's real IP instead of the CDN edge IP, open **Policy Studio → Advanced settings → CDN & trusted reverse proxies** or configure `[server]`:

- **Cloudflare:** Turn on `trust_cloudflare_ips = true`. SilkGate includes Cloudflare's official IPv4 and IPv6 edge CIDRs offline (refreshed automatically when `bots.auto_sync_official_feeds = true`). On direct Cloudflare connections, `trust_cloudflare_ips` reads `CF-Connecting-IP` automatically and trusts only Cloudflare's visitor-IP and scheme information—not arbitrary forwarded headers or spoofed `X-Silkgate-TLS-*`. Include `real_ip_header = "CF-Connecting-IP"` too when local Nginx sits between Cloudflare and SilkGate:

```toml
[server]
trust_cloudflare_ips = true
real_ip_header = "CF-Connecting-IP"
```

- **Alibaba Cloud CDN, Tencent EdgeOne or other CDNs:** Selecting a vendor preset in the console fills `real_ip_header` (`Ali-CDN-Real-IP` on Alibaba Cloud, `EO-Connecting-IP` on Tencent EdgeOne), and you must also add your provider's published origin-pull CIDRs to `trusted_proxies` (keeping loopback for local Nginx; replace `192.0.2.0/24` below with your CDN's actual ranges):

```toml
[server]
trusted_proxies = ["127.0.0.1/32", "::1/128", "192.0.2.0/24"]
real_ip_header = "Ali-CDN-Real-IP"
```

SilkGate reads forwarded addresses from right to left and only honors `real_ip_header` when a trusted non-local proxy or Cloudflare CIDR is verified in the chain. If Nginx sits between the CDN and SilkGate, keep `$proxy_add_x_forwarded_for` and forward the CDN header (`proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;`). Apply the change, then visit an uncached page over Wi-Fi and mobile data and confirm two distinct visitor IPs appear in Live Inspector.
