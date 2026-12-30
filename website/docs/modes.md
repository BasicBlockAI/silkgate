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

SilkGate handles HTTPS directly. [Install your certificate and key](/docs/#https) and keep the app port private. SilkGate can also reach an HTTPS backend or a local socket such as `unix:///run/app.sock`.

## Multiple domains on one server {#multi-site}

One SilkGate process can protect and route several domains at once. Pick the pattern that matches how your server handles HTTPS and routing today:

| Server setup | Where domains are routed | What to put in `silkgate.toml` |
| --- | --- | --- |
| **Nginx or Caddy in front** (including 1Panel / aaPanel) | Each site's `proxy_pass` points to `http://127.0.0.1:8080` (keeping `Host $http_host`) | One `[[sites]]` block per domain (`host` + `target`); optional `host` on `[[routes]]` |
| **Direct HTTPS on `:443`** (no Nginx) | SilkGate terminates HTTPS and forwards each domain to its backend | Default cert in `[tls]` (or first site), plus `cert_file` and `key_file` in each `[[sites]]` block |
| **ForwardAuth or `silkgate-nginx`** | Nginx / Caddy / Traefik keeps serving static folders and routing backends | Leave `[[sites]]` empty; add `host = "chat.example.com"` on `[[routes]]` rules for specific domains |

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

- **How domains match:** Exact domains (`"chat.example.com"`) match before wildcards (`"*.example.com"`, longest suffix wins). Any domain without a matching `[[sites]]` block falls back to `[server].target`. On direct `:443`, wildcard certificates follow standard X.509 single-label rules (`*.example.com` covers `chat.example.com`, not `a.b.example.com` or bare `example.com`), and cross-certificate HTTP/2 connection reuse returns `HTTP 421` so browsers open a separate TLS connection automatically.
- **Sharing one pass across your own subdomains:** By default, pass cookies apply only to the exact host (`www.example.com` and `chat.example.com` verify separately). If you trust all subdomains under `example.com` and want one check to cover `www.example.com` and `api.example.com`, set `cookie_domain = "example.com"` under `[security]`:

```toml
[security]
protection_mode = "observe"
cookie_domain = "example.com"
```

Leave `cookie_domain` unset for untrusted tenant subdomains. Unrelated domains hosted on the same SilkGate instance (such as `other-site.org`) still receive host-only cookies automatically.
- **Applying `[[sites]]` changes:** Edit `/etc/silkgate/silkgate.toml` on the server, then run `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`. Per-domain `[[routes]]` rules can be edited directly in the Web Console.

## Keep multiple backends with ForwardAuth {#forwardauth}

Suppose Nginx serves a Vue build, sends `/api/` to FastAPI and `/blog/` to another app. ForwardAuth lets it ask SilkGate “can this request go through?” at `/__silkgate/auth`. The existing proxy still picks the app and carries the response, including live chat.

Run **one** command for your proxy. It prints a sample and leaves your files alone.

```bash
silkgate init --nginx
silkgate init --caddy
silkgate init --traefik
```

1. Adapt the example’s domain, ports and app addresses. Keep the generated verification routes, including `/__silkgate/`, separate from the pages being checked. Keep the generated host headers (`X-Original-Host $host;` in Nginx, or `X-Forwarded-Host` with `Forwarded` stripped in Caddy and Traefik)—when domain-scoped `[[routes]]` are active, SilkGate rejects missing or conflicting host headers rather than guessing.
2. Route the [secret console path](/docs/#partial) directly to SilkGate, or use the SSH tunnel.
3. Preserve `Set-Cookie` on the way back to the browser. Caddy's `forward_auth` copies headers to the app. Use a full reverse proxy chain if you need automatic pass renewal with Caddy.
4. Test and reload the proxy. Open both a page and an API through it, then check the [console](/docs/onboarding).

## Cloudflare, Alibaba Cloud or Tencent Cloud CDN {#cdn}

A CDN answers some requests from a nearby copy. SilkGate only sees requests the CDN sends back to your server. Keep the console, `/__silkgate/`, protected pages, APIs and personalized responses out of shared caches.

If all visitors appear to have the same IP, SilkGate may only see the CDN node. Under `[server]`, set two things.

1. `trusted_proxies` lists **which servers can report a visitor address**. Keep local Nginx and add the current origin-facing address ranges from your provider, including IPv6 if used. Only trust known proxies. Never add the entire internet.
2. `real_ip_header` optionally names **where the CDN writes that address**. Choose the header your provider actually overwrites, such as `CF-Connecting-IP` (Cloudflare), `Ali-CDN-Real-IP` (Alibaba Cloud) or `EO-Connecting-IP` (Tencent EdgeOne).

Here `192.0.2.0/24` is an example range. **Replace it** with your CDN's real ranges. Keep your existing `bind` and `target`.

```toml
[server]
trusted_proxies = ["127.0.0.1/32", "::1/128", "192.0.2.0/24"]
real_ip_header = "CF-Connecting-IP"
```

SilkGate reads forwarded addresses from right to left. It only uses the special header with a trusted non-local proxy in the chain. If Nginx sits in between, keep `$proxy_add_x_forwarded_for` and pass the CDN header through. Apply the change, then visit an uncached page over Wi-Fi and mobile data. Look for two different visitor addresses in Live Inspector.
