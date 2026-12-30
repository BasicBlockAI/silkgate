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

## 4. Why does everyone have a CDN address?

Check `[server].trusted_proxies` for the CDN's current origin-facing ranges and any proxy in front of SilkGate. Keep `X-Forwarded-For` on Nginx. If using `real_ip_header`, check that the CDN writes that exact header and overwrites client input. Loopback alone doesn't establish a trusted CDN. [Compare the settings and test on two networks](/docs/modes#cdn).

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

### Why can't I edit sites in the Web Console?

The console cannot change `[[sites]]`, `[server].target` or certificate paths. This prevents someone with a stolen admin session from redirecting requests to internal services.

Edit `/etc/silkgate/silkgate.toml` on the server. Run `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate` to check and apply it.

You can still edit `[[routes]]` rules in the console. Use **Domain (optional)** to limit a rule to one domain.

### Why does api.example.com ask for verification after www.example.com?

Pass cookies apply only to the current host by default. If you trust every subdomain under `example.com`, set `cookie_domain = "example.com"` under `[security]`. Other domains served by the same SilkGate instance keep separate cookies.

For browser calls from `www.example.com` to `api.example.com`, also configure credentials and CORS as shown in the [API guide](/docs/api-shield). Keep `require_dynamic_sig = false` on these calls. To use SDK signatures, proxy `/api/*` through the page's own domain.

### Why do I see HTTP 421 Misdirected Request?

A browser may reuse an HTTP/2 connection for another domain when the connection is eligible for reuse. If SilkGate handles HTTPS directly and the requested domain is configured for a different certificate, it returns `421 Misdirected Request`. The browser can open a separate TLS connection and retry.

In a multi-domain setup, a missing or invalid request host can also cause `421`. Opening a new connection does not repair an invalid host.

When testing with `curl`, keep the domain in the URL and any `Host` override consistent. To connect to a specific IP, use `--resolve`, as shown in the [HTTPS test](/docs/#https-multi-site).
