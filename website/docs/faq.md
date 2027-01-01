# Troubleshooting Common Problems

If a working feature fails just after you enable Enforce, switch back to **Observe** in **Policy Studio** and apply. Check the failing path in **Live Inspector** and compare it with the first match in **Route simulator**.

## 1. Why does the console show 404, or return 403 on login or save? {#console}

**404** often means your app received the request. [Find the current Secret Path](#password). Make sure the address ends in `/`. If the console works [through an SSH tunnel](/docs/#login), check Nginx and CDN routing. For a partial proxy or ForwardAuth, [add the console location](/docs/#partial) with the actual path.

**403 when you submit** can mean SilkGate sees a different site address from the browser. Use the same HTTPS domain for opening and signing in. In the Nginx location that handles the console, keep both lines.

```nginx
proxy_set_header Host              $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Keep console URLs out of CDN caches. If you use a CDN, check that it reaches Nginx over HTTPS and preserves the domain.

## 2. Startup failed with “Address already in use” or “Permission denied” {#startup}

```bash
sudo journalctl -u silkgate -n 30 --no-pager
sudo ss -ltnp
```

**Address already in use.** Find the process next to `:8080` or `:443`. If Spring Boot owns `8080`, keep `target = "http://127.0.0.1:8080"` and set `bind = "127.0.0.1:18080"`. Use `18080` for Nginx too. If Nginx owns `443`, use [path A](/docs/#nginx).

**Permission denied.** If the error names a certificate or key, [copy both files for the service user](/docs/#https). Keep the private key at `0600`. If it names port `443`, use the installed systemd unit, which grants permission to listen there. After correcting the file, run the check before restarting.

```bash
sudo nano /etc/silkgate/silkgate.toml
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl restart silkgate
sudo systemctl status silkgate --no-pager
```

If the service is running but the site shows `502`, try the `target` address directly on the VPS with `curl -i http://127.0.0.1:3000/`. Check the port, the app process and [which container can reach it](/docs/modes#containers).

## 3. My app, WeChat mini-program, webhook or script gets 403 JSON

Look for `{"error":"silkgate_verification_required"}` and `X-Silkgate-Mitigated: challenge`. These callers can't open a verification page.

- For an exact callback, expand its row and click **Exempt path**. For several, put `/api/webhook/*` or `/api/mobile/*` with `level = "exempt"` above `/api/*` and `/*`.
- For a trusted server with a dedicated fixed IP, consider `allow_ips`. Your own server jobs can send the configured `bypass_token` in `X-Silkgate-Bypass`. Keep this secret server-side.
- [Separate shared app and web paths](/docs/configuration#shared-api). Keep authenticating callers at the backend. Send a test notification and check delivery before resuming Enforce.

## 4. Can I use SilkGate behind Cloudflare or another CDN? Why does everyone have a CDN address?

Yes—you can keep Cloudflare, Alibaba Cloud CDN, Tencent EdgeOne or another CDN in front of SilkGate. When a CDN terminates HTTPS, SilkGate checks pass cookies against the browser HTTP headers available to it, while WASM verification, Checkbox fallback, per-session limits, signed APIs and country rules continue to work.

If every visitor appears under a CDN edge IP, open **Policy Studio → Advanced settings → CDN & trusted reverse proxies**:

- **Cloudflare:** Select the **Cloudflare** preset (turns on `trust_cloudflare_ips = true`, which reads `CF-Connecting-IP` directly on Cloudflare connections; keep `real_ip_header = "CF-Connecting-IP"` too when local Nginx sits in front).
- **Other CDNs:** Selecting a preset fills `real_ip_header` (such as `Ali-CDN-Real-IP` or `EO-Connecting-IP`), and you must also paste your CDN's published origin-pull CIDRs into `trusted_proxies`. If Nginx sits in between, keep `X-Forwarded-For` and pass the CDN header through. [Compare the settings and test on two networks](/docs/modes#cdn).

## 5. Why does chat arrive all at once, or WebSocket fail?

- **Streaming chat.** Check whether the app sends `text/event-stream` (SSE) and flushes each part. If the backend streams normally, set `proxy_buffering off;` in the Nginx location serving the chat. Check CDN buffering and idle timeouts too.
- **WebSocket.** Use the [complete Nginx map and location](/docs/#whole-site), including HTTP/1.1, `Upgrade` and `Connection`. Check for `101 Switching Protocols` in the browser Network panel. A `403` may mean the page needs to obtain its pass before opening the socket.

SilkGate forwards these streams as they arrive. In ForwardAuth, the original proxy carries them. [Nginx WebSocket settings](https://nginx.org/en/docs/http/websocket.html) · [Nginx buffering](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering)

## 6. A React or Vue tab sat idle for hours. Why does the next click get 403?

Save the draft first. Open a protected page in another tab to refresh the browser pass. Return and check whether the action completed. **Never automatically resubmit a payment.**

The default pass lasts four hours. Active same-origin browser calls can renew it after halfway. An idle page gets up to 300 seconds of grace for eligible requests with matching connection details. After that, an API may return `403` with `silkgate_verification_required`. That alone doesn't mean your app login expired. For `X-Silkgate-Sig-Error`, [check signing](/docs/api-shield).

## 7. Will one roommate use up our quota? What if I switch to 5G?

`session_rpm` counts separately per verified session on each rule. A roommate's `429` doesn't use your allowance. If everyone on campus or at work is affected, check shared IP or network blocks and leave `verify_rate_limit_per_min = 0`.

With `strict_ip_binding = false`, an IP change alone doesn't invalidate your pass. A network switch can still interrupt an open connection. Reconnect the stream if needed.

## 8. I lost the console URL or sgadmin password {#password}

For a systemd install, **find the path** without changing anything on an initialized server.

```bash
sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml
```

Use the printed **Secret Path** with your domain. If you lost the password too, **reset it**. Save the new value privately and reload the running service.

```bash
sudo -u silkgate silkgate admin reset-password --config /etc/silkgate/silkgate.toml
sudo systemctl reload silkgate
```

For the standalone container use `docker exec silkgate silkgate admin info --config /etc/silkgate/silkgate.toml`. For the combined image use `docker compose exec web silkgate admin info --config /var/lib/silkgate/silkgate.toml` with your service name. To reset, replace `info` with `reset-password`, then run `docker kill --signal=HUP silkgate` or `docker compose kill -s HUP web` respectively.

## 9. Cookies, static files and cross-origin calls

- If a successful check keeps coming back, enable site cookies. Verify that the proxy passes `Set-Cookie` to the browser and that the next request sends `Cookie`.
- For images and scripts check the exact path and `exempt_static_assets`. A specific rule can override the usual exemption.
- A standard cross-origin `OPTIONS` preflight passes automatically. Your app must still return the right permissions. Check the actual request separately.

## 10. Multiple domains {#multi-site}

### Can I add or edit sites in the Web Console?

Yes. Open **Policy Studio → Route rules → Domains and backends** and click **Add site** to set each domain's backend (and optional TLS certificate or `Host` overrides), or edit `[[sites]]` directly in **Policy Studio → silkgate.toml**. Changes apply immediately without restarting.

Only listener ports and startup credential file paths require restarting SilkGate on the server.

### Why does api.example.com ask me to verify again after I’ve already verified on www.example.com?

Pass cookies apply only to the current host by default. If you trust every subdomain under `example.com`, set `cookie_domain = "example.com"` under `[security]`. Other domains served by the same SilkGate instance keep separate cookies.

With `cookie_domain = "example.com"` (or `api_sig_domains = ["example.com"]`), `sdk.js` also signs browser calls from `www.example.com` to `api.example.com`. Keep your API's CORS configuration allowing `https://www.example.com` (plus `Access-Control-Allow-Credentials: true` for cookie login, or allowing `Authorization` for Bearer JWTs). See the [API guide](/docs/api-shield#cross-subdomain).

### Why do I see HTTP 421 Misdirected Request?

Browsers can sometimes reuse one HTTP/2 connection for several domains. If SilkGate handles HTTPS directly and the requested domain is configured for a different certificate, it returns `421 Misdirected Request`. The browser can open a separate TLS connection and retry.

In a multi-domain setup, a missing or invalid request host can also cause `421`. Opening a new connection does not repair an invalid host.

When testing with `curl`, keep the domain in the URL and any `Host` override consistent. To connect to a specific IP, use `--resolve`, as shown in the [HTTPS test](/docs/#https-multi-site).

## 11. Traffic trends and disk request logs {#logs}

### Do traffic charts reset when I restart or upgrade SilkGate?

No. SilkGate saves cumulative counters, `24h` (`1m`) and `7d` (`1h`) global and per-site trend bars, and the latest 200 events to `telemetry.json` in its data directory (`0600`), normally every 30 seconds when updated and on graceful shutdown. In Docker, mount `/var/lib/silkgate/data` (or `/var/lib/silkgate` on the combined Nginx image) so recreating the container preserves the file.

### Will turning on request logs fill up a small VPS disk?

By default `event_log = "off"` writes no request log files. When you switch to `event_log = "file"`, log rotation and retention are controlled by `max_file_size_mb` (`10` MiB by default) and `max_files` (`5` `.gz`-compressed backups by default, about `60 MiB` before compression); older backups roll off automatically. If you let host `logrotate` manage rotation instead, set `max_file_size_mb = 0` and run `sudo systemctl reload silkgate` after rotating so SilkGate reopens the file without dropping connections.

### What happens if an old `.gz` log backup is damaged when I export logs?

SilkGate does not abort the download. It skips the unreadable archive data, exports up to 5,000 readable matching records from the active log and backups, scanning at most 64 MiB of decompressed data, and shows a warning notice in the console (with `X-Silkgate-Incomplete: true` on the HTTP response).

### Can SilkGate notify Slack, Telegram, Feishu, DingTalk, WeCom or email when my origin returns 5xx, an API is being scraped, or a certificate is expiring?

Yes. Open **Policy Studio → Advanced settings → Anomaly alerts (webhook & email)** to enable webhook bots (Feishu/Lark, DingTalk, WeCom, Slack, Discord, Telegram or signed JSON) and/or direct SMTP email (with 1-click presets for Gmail, QQ Mail, 163 Mail, Tencent Exmail, Alibaba Mail and Feishu Mail; use an app authorization code for providers that require one). Built-in signals track origin `5xx` errors, enforced `HTTP 403` blocks (excluding normal browser challenges), `429` + signature API rejections, failed console logins, and certificate expiry, and you can add custom 1-minute or 5-minute rules per domain or path (such as `/api/sms/*`). Click **Send test alert** or **Send test email** to verify delivery. See [`[alerts]` in the configuration reference](/docs/configuration#alerts).

## 12. Upgrading to a new version {#upgrade}

### Will re-running `install.sh` or `docker compose pull` overwrite my `silkgate.toml`, password or visitor sessions?

No. Upgrades preserve `silkgate.toml`, `admin.cred`, `master.key` (unexpired visitor passes), `telemetry.json`, `.mmdb` GeoIP files and `acme/` certificates. On Linux, `install.sh` backs up `/usr/local/bin/silkgate.prev` and checks your existing configuration with the new binary first—restoring the previous binary without restarting if validation fails, and restarting an active service if validation passes (open connections may reconnect). In Docker, retain the same `/etc/silkgate` and `/var/lib/silkgate` volumes when pulling and recreating the container. See [upgrading and version rollback](/docs/#upgrade).

## 13. Automatic Let's Encrypt HTTPS {#acme}

### Why is my automatic Let's Encrypt certificate still pending or retrying?

Check four things:

1. **DNS records:** Every domain in `acme_domains` (and exact public `[[sites]]` domains without manual certificates) must resolve to this server's public IP—including IPv6 if you publish an `AAAA` record.
2. **Direct port `443` access:** Port `80` being closed is fine (`TLS-ALPN-01` works on port `443` alone), **provided** Let's Encrypt's TLS handshake reaches SilkGate directly without another CDN or HTTPS proxy terminating TLS in front. If a CDN terminates HTTPS in front, use your CDN's origin certificate as manual `cert_file` / `key_file` PEM files instead.
3. **Wildcards:** Entries such as `*.example.com` require DNS-01 validation outside SilkGate; supply manual `cert_file` and `key_file` paths for wildcard certificates.
4. **Logs and manual retry:** Run `sudo journalctl -u silkgate -f` on the server, or open **Policy Studio → Advanced settings → Standalone HTTPS** in the Web Console to view the last error and click **Retry now** after fixing DNS or firewall rules.

## 14. Country and regional rules {#countries}

### Will setting target regions block traveling users, payment webhooks or search crawlers?

With `non_target_action = "escalate"` (recommended), browsers outside `target_countries`—as well as public IPs without country attribution—confirm once with a checkbox on `silent` routes instead of receiving `403`, and verified search crawlers continue to follow `[bots]` rules. Top-ordered `exempt` routes (such as payment webhooks), `allow_ips` and `X-Silkgate-Bypass` always run before country rules. Only `deny_countries` or `non_target_action = "deny"` returns `403` to browsers and crawlers from blocked countries.
