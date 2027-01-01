# SilkGate on your first Linux server

English | [简体中文](../zh-CN/overview.md)

SilkGate sits in front of your app. Visitors keep using the same URL.  
A fresh install starts in **Observe** mode (`observe`). It records which requests would trigger a rule and lets them through without a browser challenge.  
The installer leaves your existing site configuration alone.  
You'll test SilkGate on the server before sending visitors through it.  
The gateway and Web Console run in one executable. There's no separate database to install.

```text
Before  Browser → Nginx :443 → App :3000
After   Browser → Nginx :443 → SilkGate :8080 → App :3000
```

## Pick one setup

| What's on your server? | Follow this section |
| --- | --- |
| Nginx already serves your site | [A · Keep Nginx](#nginx), the most common setup |
| No Nginx, and port `443` is free | [B · Serve HTTPS directly](#https) |
| Docker or Docker Compose | [C · Run SilkGate in Docker](#docker) |

Follow just one setup. These examples use Ubuntu or Debian and assume your app is already running. Already installed SilkGate? See [upgrading without losing settings or sessions](#upgrade).

> [!TIP]
> **Using Cloudflare, Alibaba Cloud CDN or Tencent EdgeOne?** Keep your CDN enabled. After signing in to the console, open **Policy Studio → Advanced settings → CDN & trusted reverse proxies** and select **Cloudflare** (or add your CDN's origin-facing CIDRs and visitor-IP header) so SilkGate sees each visitor's real IP. When a CDN terminates HTTPS, SilkGate verifies pass cookies using the browser traits available to it.

Start **on your computer**. Open PowerShell on Windows or Terminal on macOS or Linux. Replace `user` and `SERVER_IP` with your SSH username and the server's public IP address.

```bash
ssh user@SERVER_IP
```

Once you're logged in, run the remaining commands **on the server** until the guide tells you to switch back to your computer.

Install any missing tools first.

```bash
sudo apt update && sudo apt install -y curl nano less
```

> [!TIP]
> **New to nano?** Move with the arrow keys and type or paste to edit. Press Ctrl+W to search. To save and exit, press Ctrl+O (the letter O), Enter, then Ctrl+X.

<a id="nginx"></a>

## A · Keep your existing Nginx setup

Nginx keeps handling your domain, HTTPS and certificates. You'll point it at SilkGate, which forwards requests to your app.

This example assumes Nginx and the app run on the host. If Nginx runs in a container, use setup C.

<a id="app-port"></a>

### 1. Find your site configuration and app port

```bash
sudo nginx -T 2>&1 | less
```

Type `/example.com`, substituting your domain, and press Enter. Press `n` to move to the next match.

Find the `server` block listening on `443`. Look for `proxy_pass` inside `location /`. For example:

```nginx
proxy_pass http://127.0.0.1:3000;
```

Here the app listens on port `3000`.

Type `?^# configuration file` and press Enter to search backward for the current filename. Note the path, such as `/etc/nginx/sites-enabled/example.com`, then press `q` to quit.

Test the app directly. Use your own domain and port.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

If your app has no homepage, replace `/` with a working endpoint such as `/health`.

Check that you get the usual response. If you get `Connection refused`, use `sudo ss -ltnp` to check which programs are listening and on which ports.

### 2. Install SilkGate and set the app address

The [installer](../../../website/public/install.sh) verifies the archive and sets up a service account, a configuration file and a systemd service. It preserves existing settings.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
```

Find the existing `[server]` section. Set `target` to the app address you just tested.

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

`bind` is where SilkGate listens. `target` is where your app already runs.

If your app uses `8080`, leave it there and put SilkGate on `18080`.

```toml
[server]
bind = "127.0.0.1:18080"
target = "http://127.0.0.1:8080"
```

Use `18080` for the SilkGate test and Nginx configuration below if you make this change.

Edit the existing settings in place. Don't add a second `[server]` section. Leave `protection_mode = "observe"` under `[security]`.

Press **Ctrl+O**, **Enter**, then **Ctrl+X** to save and exit.

<a id="start"></a>

### 3. Start SilkGate and test it on the server

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

Look for `configuration OK` and `mode=observe`. The message `geoip=not-installed` is fine.

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

Save the **`Secret Path`, `Username` and `Password`** from the log. SilkGate prints the initial password only when it creates the account.

Now send the request through SilkGate.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

You should get the same response as in step 1.

If you get a `502`, check `target`. If you can't connect to `8080`, check `bind` and the startup log. **Leave Nginx alone until this test passes.**

<a id="whole-site"></a>

### 4. Back up and edit your site's Nginx configuration

Replace the first line with the path you found in step 1.

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

Make this backup only once. Keep the terminal open so you can restore the file quickly if needed.

Find the existing `location /` in your HTTPS `server` block. Change the app address to SilkGate's address and merge in the settings below. Keep any other settings your app needs, such as timeouts and upload limits.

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

This covers regular web pages, JSON APIs and streaming responses such as AI chat over SSE. Don't add a second `location /` or a trailing slash to the `proxy_pass` address.

> [!TIP]
> **If your site uses WebSockets, add these four lines.**
>
> If your site file is included directly inside `http`, put the following at the top of that file, outside all `server` blocks. Skip the map if `$connection_upgrade` is already defined.
>
> ```nginx
> map $http_upgrade $connection_upgrade {
>     default upgrade;
>     ''      '';
> }
> ```
>
> Then replace `proxy_set_header Connection "";` in `location /` with:
>
> ```nginx
> proxy_set_header Upgrade    $http_upgrade;
> proxy_set_header Connection $connection_upgrade;
> ```
>
> A `map` can't go inside `server` or `location`.

<a id="partial"></a>

If your site has other `location` blocks, only requests forwarded to SilkGate will pass through it. For selected paths or ForwardAuth, see the [proxy configuration guide](configuration.md#nginx) for the entry pages, APIs, verification endpoints and console path.

<a id="reload"></a>

### 5. Check and reload Nginx

Press **Ctrl+O**, **Enter**, then **Ctrl+X** to save and exit. Run:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Look for `test is successful`. Once the reload completes without errors, open your usual site and check that it works.

If the check fails, fix the file and line shown in the error. Reopen the file with `sudo nano "$site"` so you don't overwrite the backup.

### 6. Add another domain

Skip this if you only run one site. Suppose the second site is `chat.example.com` and its backend listens on port `8000`. Add this `[[sites]]` block at the end of `/etc/silkgate/silkgate.toml` (or add it in the Web Console under **Policy Studio → Route rules → Add site**):

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

1. Check and reload SilkGate with `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`.
2. Run `curl -i -H 'Host: chat.example.com' http://127.0.0.1:8080/` on the server. Check that you get the second app's usual response.
3. Back up the second site's Nginx configuration. Follow step 4 to point its `location /` to `http://127.0.0.1:8080` and include the same headers.
4. Run `sudo nginx -t && sudo systemctl reload nginx`, then open the second site in your browser.

**Setup A is complete.** [Sign in and check your traffic](#login).

<a id="https"></a>

## B · Serve HTTPS directly without Nginx

Point your domain's A record at the server's public IPv4 address. Allow incoming TCP traffic on port `443` (and port `80` if you want automatic `http://` → `https://` redirects) in your cloud firewall and on the server.

### 1. Check the app and install SilkGate

Run these commands **on the server**.

```bash
sudo ss -ltnp
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

Make sure port `443` is free and your app responds normally on its actual port. Then install SilkGate.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

### 2. Configure automatic Let's Encrypt HTTPS (or existing PEM files)

Open `/etc/silkgate/silkgate.toml`:

```bash
sudo nano /etc/silkgate/silkgate.toml
```

- **Automatic Let's Encrypt (`acme_enabled = true`, no Certbot needed):** replace `example.com` with your public domain and `target` with your app address. Port `443` alone is sufficient (`TLS-ALPN-01`) when public HTTPS traffic reaches SilkGate directly without another CDN or proxy terminating TLS in front:

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

- **Existing PEM files (or wildcard `*.example.com` certificates):** copy your fullchain and private key for the `silkgate` service account first:

```bash
sudo install -o silkgate -g silkgate -m 0644 /path/to/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 /path/to/privkey.pem /etc/silkgate/privkey.pem
```

Then set `cert_file = "/etc/silkgate/fullchain.pem"` and `key_file = "/etc/silkgate/privkey.pem"` under `[tls]`. Repeat the two `sudo install` commands and run `sudo systemctl reload silkgate` whenever a manually managed certificate renews.

### 3. Validate, start and test HTTPS

Leave Observe mode enabled. Save the file and check the configuration:

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

Save the **`Secret Path`, `Username` and `Password`** from the log. With `acme_enabled = true`, initial certificate validation runs automatically (follow progress with `sudo journalctl -u silkgate -f`, or inspect status, remaining validity and **Retry now** in the Web Console under **Policy Studio → Advanced settings → Standalone HTTPS**). SilkGate renews certificates automatically without restarting. Test HTTPS locally once issued:

```bash
curl -i --resolve example.com:443:127.0.0.1 https://example.com/
```

To add another HTTPS domain, add a `[[sites]]` entry with `host` and `target` in the Web Console (or `silkgate.toml`); when `acme_enabled = true`, SilkGate automatically certifies exact public `[[sites]]` domains too (see [adding a second HTTPS domain](../../../website/docs/index.md#https-multi-site)).

**Setup B is complete.** [Sign in and check your traffic](#login).

<a id="docker"></a>

## C · Docker or Docker Compose

Choose one of the two methods below. Run the commands **on the server**.

### C1. You already run Nginx in Compose

Open your existing Compose project directory. The examples use `compose.yaml` and a service called `web`. Substitute your own filename and service name.

```bash
docker compose config --services
cp -p compose.yaml "$HOME/compose-before-silkgate.yaml"
nano compose.yaml
```

Change the Nginx service's `image:` line to:

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

Add this line under its existing `volumes:` section.

```yaml
- ./silkgate-state:/var/lib/silkgate
```

This directory keeps your configuration, keys and sign-in details. Preserve the existing ports, certificates and Nginx configuration mounts.

Save the file and update just the Nginx service.

```bash
docker compose config -q && docker compose up -d --no-deps web
docker compose ps
docker compose logs web
```

Once the container starts, open your usual site and check that it works. Save the **`Secret Path`, `Username` and `Password`** from the log.

The combined image takes care of console routing.

**Setup C1 is complete.** [Sign in and check your traffic](#login).

### C2. Run a standalone SilkGate container

This example assumes the app runs on the Linux host. First check that the app responds.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

Use your actual app port below. If the app already uses `8080`, change `SILKGATE_BIND` to `127.0.0.1:18080`.

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest
```

```bash
docker logs silkgate
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

Save the **`Secret Path`, `Username` and `Password`** from the log. Check that the response through SilkGate matches the direct response from your app.

If you just want to try it locally, use the SSH tunnel in the next section. The container currently accepts connections only from the host.

If Nginx already serves your site on the host, run:

```bash
sudo nginx -T 2>&1 | less
```

Search for your domain. Look above the matching site for the nearest `# configuration file` line. Press `q` to quit and substitute the actual filename below.

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

Update the existing `location /` and keep any other settings your app needs.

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

> [!TIP]
> Only WebSocket sites need the upgrade settings. Add the following map at the top of a site file included directly inside `http`, outside the `server` blocks. Skip it if the variable is already defined.
>
> ```nginx
> map $http_upgrade $connection_upgrade {
>     default upgrade;
>     ''      '';
> }
> ```
>
> Replace `proxy_set_header Connection "";` with:
>
> ```nginx
> proxy_set_header Upgrade    $http_upgrade;
> proxy_set_header Connection $connection_upgrade;
> ```

Save the file and run:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

If the app also runs in a container, see [Docker networking](configuration.md#docker) for the correct app address.

<a id="login"></a>

## Sign in to the Web Console and check your traffic

<a id="credentials"></a>

### Find your console address and initial password

The first startup log contains lines like these:

```text
Admin URL   : http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/
Secret Path : /k9m2p4x8q1w5n3r64t/
Username    : sgadmin
Password    : V8rP2xQ7mK4wN9sF3tY6
```

- `Secret Path` is your randomly generated console path. Copy both slashes.
- `Username` is your sign-in name.
- `Password` is your initial password. SilkGate prints it only when it creates the account.

These are examples. Use the values from your own log and keep them private.

### Open the console on your computer

If you have an HTTPS domain, append your `Secret Path` to the site URL.

```text
https://example.com/k9m2p4x8q1w5n3r64t/
```

Sign in with the username and password from your log.

**Why can't I just open the `127.0.0.1:8080` address from the log?**

`127.0.0.1` refers to the machine you're using. On the server it means the server. In your browser it means your own computer.

If you don't have a domain yet and you're using a local HTTP listener, open **another terminal on your computer** and run:

```bash
ssh -N -L 8080:127.0.0.1:8080 user@SERVER_IP
```

Leave the connection open. It's normal for the terminal to stay blank.

Now you can open `http://127.0.0.1:8080/` to visit the site. Append your `Secret Path` to open the console.

If SilkGate uses `18080` on the server, change only the last port in the SSH command to `18080`. Keep the port closed to the internet.

### Check that it worked

1. Open **Overview** in the console and note the **Requests · 60s** count.
2. Open your site in another tab. Visit a few pages or call an API endpoint.
3. Check that everything works as usual, then refresh the console.

**If the site works and you can see the requests you just made, that route is going through SilkGate.**

Below the top counters, the **Traffic trends** chart shows traffic for all sites or one domain over `1h`, `6h`, `24h` or `7d` and keeps it across restarts. Clicking a bar searches saved request logs for that period. File logging is off by default; when you need searchable history or CSV/JSONL exports beyond the latest 200 events, enable rotating local `.jsonl` / `.gz` files under **Policy Studio → Advanced settings → Request Audit & Event Logs (JSONL)**.

If the count doesn't change, try an uncached page and check which Nginx `location` handles it. A test through the SSH tunnel confirms the local setup. Use your public domain to check the route visitors take.

### When should I switch to Enforce?

Leave SilkGate in Observe for a while. Test sign-in, payment webhooks, mobile apps, mini-programs and scheduled jobs.

Many of these clients can't complete a browser check. In **Live Inspector → Observed**, expand a request you recognize and click **Exempt path**. Test those clients again before enabling **Enforce** (`enforce`).

Once you enable enforcement, browsers can usually complete the check in the background. On subsequent visits, the browser sends a cookie showing that it passed. You can also limit API calls per browser session, require checkbox verification outside your primary visitor regions, or set separate rules for search engines and training crawlers.

Your app remains responsible for sign-in, permissions and payment verification. See the [exemption checklist and route examples](configuration.md) for details.

<a id="upgrade"></a>

## Upgrade without losing settings or sessions

Upgrades preserve `silkgate.toml`, `admin.cred`, `master.key` (unexpired visitor passes), `telemetry.json` trend charts, `.mmdb` GeoIP databases and `acme/` certificates:

- **Linux (`install.sh`):** Re-run `curl -fsSL https://silkgate.io/install.sh | sudo sh`. The script backs up the current binary to `/usr/local/bin/silkgate.prev` and checks your configuration with the new version first. If the check fails, it restores the previous binary without restarting the running service; if the check passes, it restarts an active `silkgate` service (open connections may reconnect).
- **Docker:** Pull the new image and recreate the container while keeping the same `/etc/silkgate` and `/var/lib/silkgate` volume mounts.

To roll back to the previous Linux binary:

```bash
sudo install -m 0755 /usr/local/bin/silkgate.prev /usr/local/bin/silkgate && sudo systemctl restart silkgate
```

<a id="rollback"></a>

## Roll back in 10 seconds or uninstall

### If Nginx runs on the host

Restore the backup in your original SSH session.

```bash
sudo cp "$HOME/site-before-silkgate.conf" "$site" &&
sudo nginx -t &&
sudo systemctl reload nginx
```

If you've opened a new session, first run `site=/etc/nginx/sites-enabled/example.com` with your actual site filename.

Check that the site works again before stopping SilkGate. Nginx needs to be pointing directly at your app first.

### If SilkGate serves HTTPS directly

```bash
sudo systemctl disable --now silkgate
```

This takes the HTTPS endpoint offline and frees port `443`. Your app keeps running on its original port.

### If you use Docker Compose

Restore the configuration in your original project directory and recreate the Nginx service.

```bash
cp "$HOME/compose-before-silkgate.yaml" compose.yaml &&
docker compose config -q &&
docker compose up -d --no-deps web
```

### Uninstall SilkGate

For an installation made with the script or archive:

```bash
sudo systemctl disable --now silkgate
sudo rm -f /etc/systemd/system/silkgate.service
sudo rm -f /usr/local/bin/silkgate
sudo systemctl daemon-reload
```

For a standalone Docker container:

```bash
docker stop silkgate
docker rm silkgate
```

These commands keep your configuration, keys and sign-in details so you can restore the installation later.

<a id="manual"></a>

## Install from a downloaded archive

If you prefer to install the files yourself, use the following commands in place of the installer. They assume a fresh installation on Ubuntu or Debian.

Run `uname -m` to check your processor type. For `x86_64`, use the default filename below. For `aarch64`, change `x86_64` in the filename to `arm64`.

```bash
mkdir -p ~/silkgate-install && cd ~/silkgate-install
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

Wait for the checksum result to show `OK`. Then continue in the same terminal.

```bash
tar -xzf "$pkg"
sudo install -m 0755 silkgate /usr/local/bin/silkgate
sudo useradd --system --user-group --home-dir /var/lib/silkgate --no-create-home --shell /usr/sbin/nologin silkgate
sudo install -d -o silkgate -g silkgate -m 0750 /etc/silkgate /var/lib/silkgate
sudo install -d -o silkgate -g silkgate -m 0700 /var/lib/silkgate/data
sed 's|\./data/|/var/lib/silkgate/data/|g' silkgate.example.toml > installed.toml
sudo install -o silkgate -g silkgate -m 0640 installed.toml /etc/silkgate/silkgate.toml
sudo install -m 0644 silkgate.service /etc/systemd/system/silkgate.service
sudo systemctl daemon-reload
silkgate version
```

Once you see the version number, configure and start the service using your chosen setup.

## Common commands and environment variables

| Task | Run on the server |
| --- | --- |
| Check service status | `sudo systemctl status silkgate` |
| Read the startup log | `sudo journalctl -u silkgate -n 50 --no-pager` |
| Check the configuration | `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml` |
| Find the console address | `sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml` |
| Reset the console password | `sudo -u silkgate silkgate admin reset-password --config /etc/silkgate/silkgate.toml` |
| Download the IP database | `sudo -u silkgate silkgate geoip update --config /etc/silkgate/silkgate.toml` |
| Reload after editing rules or `[[sites]]`, replacing certificates, or resetting the password | `sudo systemctl reload silkgate` |
| Restart after changing `bind` or switching from HTTP to HTTPS | `sudo systemctl restart silkgate` |

Environment variables override the corresponding settings in the configuration file.

| Variable | Purpose |
| --- | --- |
| `SILKGATE_BIND` | SilkGate's listening address |
| `SILKGATE_TARGET` | Your app's address |
| `SILKGATE_WORKERS` | Worker thread count, selected automatically by default |
| `SILKGATE_MASTER_SECRET` | Shared master key |
| `SILKGATE_ADMIN_TOKEN` | Administrative access token |
| `SILKGATE_METRICS_TOKEN` | Read-only monitoring token |
| `SILKGATE_BYPASS_TOKEN` | Secret for exempting trusted service requests |
| `SILKGATE_EVENT_LOG` | Request log destination (`off`, `file` or `stdout`) |
| `SILKGATE_LOG_SCOPE` | Recorded requests (`security`, `blocked` or `all`) |
| `SILKGATE_LOG_DETAIL` | Log record detail (`minimal`, `standard` or `forensic`) |
| `SILKGATE_AUTO_INJECT_SDK` | Automatic `<head>` `sdk.js` injection (`true` or `false`) |
| `SILKGATE_TRUST_CLOUDFLARE_IPS` | Trust official Cloudflare edge CIDRs (`true` or `false`) |
| `SILKGATE_ALERTS_ENABLED` | Enable background anomaly alerts (`true` or `false`) |
| `SILKGATE_ALERT_WEBHOOK_URL` | Webhook alert destination URL |
| `SILKGATE_ALERT_SECRET` | Webhook bot or `HMAC-SHA256` signing secret |
| `SILKGATE_ALERT_SMTP_HOST` | Outbound SMTP server hostname or IP |
| `SILKGATE_ALERT_SMTP_USER` | SMTP login username |
| `SILKGATE_ALERT_SMTP_PASSWORD` | SMTP password or app authorization code |
| `SILKGATE_ALERT_EMAIL_TO` | Comma-separated alert recipient email addresses |

See the [full installation guide](https://silkgate.io/docs/) for the complete command and environment variable reference. For a closer look at how SilkGate processes requests, read the [architecture guide](../../architecture.md).
