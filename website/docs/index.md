# 5-Minute Quickstart & Setup

Suppose your blog runs at `127.0.0.1:3000`. Visitors keep using the same address. Nginx now sends their requests through SilkGate on `127.0.0.1:8080`.

```text
Before  Browser -> Nginx :443 -> App :3000
After   Browser -> Nginx :443 -> SilkGate :8080 -> App :3000
```

A fresh install starts in **Observe** (`observe`). SilkGate lets 100% of normal site traffic through and logs what its rules would have challenged or blocked. The installer leaves your running site alone. We'll check the connection to your app before switching Nginx over.

After setup, use the built-in **Web Console** to edit rules, exempt paths and download the IP database (GeoIP). You can do all three without opening another SSH session.

## Pick one path

| What you already have | Where to start |
| --- | --- |
| **A · Nginx** on the VPS, including a panel such as aaPanel or 1Panel | Most common. Nginx keeps port `443` and the certificate. Do steps 1, 2A and 3. |
| **B · No Nginx** and port `443` is free | SilkGate serves HTTPS with your certificate. Do steps 1, 2B and 3. |
| **C · Docker or Compose** | [Skip to 2C](#docker). Replace the Nginx image or run SilkGate on its own. |

A assumes Nginx and the app run on the same host. If the panel runs Nginx in a container, use C. If Nginx serves files directly or routes to several apps, see [ForwardAuth](/docs/modes#forwardauth).

## 1. Install on the VPS and find your app port (A or B)

These steps use Ubuntu or Debian with systemd. In a terminal on your laptop, replace `user` and `SERVER_IP` with the SSH login and public IP from your VPS provider. Run the rest on the VPS unless marked **laptop**.

```bash
ssh user@SERVER_IP
```

If you’re missing `curl` or `nano`, run `sudo apt update && sudo apt install -y curl nano`.

The installer checks the download, installs `/usr/local/bin/silkgate`, creates the `silkgate` service account and registers a systemd service. It creates `/etc/silkgate/silkgate.toml` once and keeps existing settings on later runs.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

Prefer to [download and verify the archive yourself](#manual)? Use that option in place of the installer.

### Check the app port {#app-port}

Find the port in your current Nginx `proxy_pass` line or app startup log. Check it here, replacing `3000` with your port. Use a known page or `/health` if your API has no homepage.

```bash
sudo ss -ltnp
curl -i http://127.0.0.1:3000/
```

Look for your app’s usual response. If you get `Connection refused`, start the app or correct the port first. Open the generated file.

```bash
sudo nano /etc/silkgate/silkgate.toml
```

Under `[server]`, **usually only `target` needs changing**. It points to the app that already works. Keep `3000` for a Next.js app on that port, or change it to e.g. `5000` for Flask or `8000` for FastAPI.

```toml
target = "http://127.0.0.1:3000"
```

**`bind` is where SilkGate listens.** Edit existing lines in place throughout this guide. Don't paste a second `[server]` or `[tls]`. Keep `protection_mode = "observe"` in `[security]`. In nano press **Ctrl+O**, **Enter**, then **Ctrl+X** to save and exit.

## 2A. Keep Nginx and your certificate {#nginx}

Leave `bind = "127.0.0.1:8080"` for local Nginx. Keep this port closed to the internet.

::: warning Spring Boot, Tomcat or Go already using 8080?
Keep the app on `8080`. Set `target = "http://127.0.0.1:8080"` and change SilkGate to `bind = "127.0.0.1:18080"`. Use `18080` for the Nginx `proxy_pass`, local tests and the **remote** end of the tunnel below.
:::

Leave Nginx as it is for now. [Start SilkGate in step 3](#start), then follow the Nginx instructions there.

## 2B. Let SilkGate serve HTTPS on port 443 {#https}

Point your domain to the VPS public IP. Allow incoming TCP `443` in your cloud firewall and on the VPS. For Certbot's HTTP check, also allow `80` and leave it free for renewals. If you already use UFW, the corresponding rules are below.

```bash
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp
```

Already have a certificate? Skip issuance. Otherwise, with port 80 free, replace `example.com` with your domain and follow the [Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html#standalone) prompts.

```bash
sudo apt update && sudo apt install -y certbot
sudo certbot certonly --standalone -d example.com
```

Replace both example paths with the ones Certbot printed. The service runs as the low-privilege `silkgate` user, which usually can't read the root-only `/etc/letsencrypt/live` directory. Give it its own copies.

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

Run `sudo nano /etc/silkgate/silkgate.toml` again. Change `bind`, keep your own `target` and remove the leading `#` from both certificate lines in `[tls]`.

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

This listens on IPv4. After each renewal, repeat both copy commands and run `sudo systemctl reload silkgate`. You can put those three commands in a Certbot deploy hook. [Go to step 3](#start).

## 2C. Docker or Docker Compose {#docker}

**Already using the official Nginx image in Compose?** In your existing service replace just `image: nginx:…` with this line. Keep your Nginx files, ports and certificates unchanged.

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

To keep rules and credentials across container replacements, add `- ./silkgate-state:/var/lib/silkgate` under the service’s `volumes:`. From your Compose directory, replace `web` with your service name.

```bash
docker compose up -d web
docker compose logs web
```

[Read the first-start message](#credentials). This image handles console routing for you.

**Running the gateway alone?** For a Linux VPS with the app on the host, [host networking](https://docs.docker.com/engine/network/drivers/host/) lets the container reach the same `127.0.0.1`. Change the app port and, if needed, SilkGate's port before running this. Keep `SILKGATE_BIND` on loopback.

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

Both volumes matter. One keeps console edits and the other keeps keys and sign-in details. For an app in a separate container, see [Docker networking](/docs/modes#containers). [Read the first-start message](#credentials) in the Docker logs.

## 3. Start, get your password and check the site {#start}

**A and B only.** Check the file as the same user that runs the service.

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

Look for `configuration OK` and `mode=observe`. `geoip=not-installed` is fine. If the check fails, [fix the error](/docs/faq#startup) first. Then start the service, enable it at boot and read the last 30 lines.

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

### Save your own Secret Path and password {#credentials}

This example is from a local install. Docker and direct HTTPS may show a domain placeholder or a different file path. The password is printed **only on first creation**. Keep it private and [reset it if needed](/docs/faq#password).

```text
====================================================================
  SilkGate Web Admin Initialized (SAVE NOW — PASSWORD SHOWN ONLY ONCE)
--------------------------------------------------------------------
  Admin URL   : http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/
  Secret Path : /k9m2p4x8q1w5n3r64t/
  Username    : sgadmin
  Password    : V8rP2xQ7mK4wN9sF3tY6
  Hash Store  : /var/lib/silkgate/data/admin.cred (0600, zero plaintext)
====================================================================
```

**Direct HTTPS or the combined Nginx image?** [Go straight to sign-in](#login). For A or the standalone container, run this on the VPS before editing Nginx. Use your actual port, domain and test path.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

Expect the usual app response from step 1. A `502` means you should check `target` before continuing. No domain or Nginx yet? [Use the tunnel](#login).

### Case A · Forward the whole site {#whole-site}

In your panel open the site's Nginx configuration. On the command line, `sudo nginx -T 2>&1 | less` shows the active files. Search for your domain with `/example.com`, press `Enter`, then `q` to exit. Use the actual file path below and keep a backup outside Nginx's include directories.

```bash
site=/etc/nginx/sites-available/example.com
sudo cp "$site" "$HOME/site-before-silkgate.conf"
```

**Before the change**, look for a line like this inside `location /` in your HTTPS `server { }` block.

```nginx
proxy_pass http://127.0.0.1:3000;
```

**After the change**, that line will read `proxy_pass http://127.0.0.1:8080;`.

First run `sudo nano /etc/nginx/nginx.conf`. Add this map once inside `http { }` so the site can use WebSockets. If `$connection_upgrade` is already defined, skip this block.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

Now run `sudo nano "$site"`. Merge this into the site's existing `location /`. Keep any settings specific to your app. Only requests that match this location pass through SilkGate.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_set_header X-Silkgate-TLS-Ciphers $ssl_ciphers;
    proxy_set_header X-Silkgate-TLS-Curves  $ssl_curves;
    proxy_set_header X-Silkgate-HTTP-Proto  $server_protocol;
    proxy_set_header X-Silkgate-TLS-Peer    $remote_addr;

    proxy_buffering off;
    proxy_set_header Upgrade    $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
```

`Host` and `X-Forwarded-Proto` preserve the public domain and HTTPS so the console can check where logins and saves came from. The four `X-Silkgate-` lines tell SilkGate how the browser connected and who connected to Nginx, helping it recognize a returning browser.

### Case B · Selected paths or ForwardAuth {#partial}

If `location /` already sends everything to SilkGate, skip this block. Otherwise add a separate location inside the HTTPS `server` for the console. Replace the placeholder with the 18 characters from **Secret Path**. Keep both slashes and leave `proxy_pass` without a trailing slash.

```nginx
location ^~ /<console-path>/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

For partial proxying, send the protected entry page, its APIs and `/__silkgate/` through the same settings as the whole-site example. For [ForwardAuth](/docs/modes#forwardauth) use the generated verification locations instead.

### Test and apply Nginx changes {#reload}

```bash
sudo nginx -t && sudo systemctl reload nginx
```

If the test fails, fix the reported file and line before reloading. In a panel, use its test and reload controls. If your site stops responding after the switch, restore the site file with `sudo cp "$HOME/site-before-silkgate.conf" "$site"` in the same terminal and run the command above again. Continue to [sign in](#login).

### Sign in from your laptop {#login}

**Don't paste the log's `127.0.0.1:8080` into your laptop browser.** It means “this machine”. In the log that's the VPS. On your laptop it points back to the laptop.

With HTTPS, append your **Secret Path** to your public domain, including the final slash. For example, open `https://example.com/k9m2p4x8q1w5n3r64t/` and sign in as `sgadmin` with your own password. There’s no separate console port.

**Testing without a domain?** For the local HTTP listener, open a second terminal **on your laptop**. Use your SSH account in place of `root` if different and replace `SERVER_IP`. Keep this terminal open.

```bash
ssh -L 8080:127.0.0.1:8080 root@SERVER_IP
```

Now open `http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/` with **your** path. The first port is on your laptop. Change the last port to `18080` if that's where SilkGate listens on the VPS.

### How do I know it worked?

1. Open your site in another browser tab (through the tunnel, use `http://127.0.0.1:8080/`). Open a couple of pages and check they load normally.
2. Refresh **Overview** in the Web Console right away. **Requests · 60s** should rise. If it stays flat, try an uncached page and check which Nginx location serves it.

::: warning Before switching to Enforce
Mobile apps, WeChat mini-programs, Alipay, WeChat Pay and Stripe webhooks, and partner scripts can't do a browser check. In **Live Inspector → Observed**, expand each known callback and click **Exempt path**. Or place `level = "exempt"` rules above `/api/*` and `/*`. Keep checking credentials and payment signatures in your app.

[Walk through the console](/docs/onboarding) before selecting **Enforce** (`enforce`). If the app and website use identical paths, [separate them first](/docs/configuration#shared-api).
:::

## Manual download instead of the installer {#manual}

Run `uname -m` on the VPS. Download the matching archive and the checksum list.

| CPU | File |
| --- | --- |
| Intel / AMD (`x86_64`) | [silkgate-linux-x86_64.tar.gz](https://silkgate.io/downloads/silkgate-linux-x86_64.tar.gz) |
| ARM (`aarch64`) | [silkgate-linux-arm64.tar.gz](https://silkgate.io/downloads/silkgate-linux-arm64.tar.gz) |
| SHA-256 | [SHA256SUMS](https://silkgate.io/downloads/SHA256SUMS) |

For a **fresh** Ubuntu or Debian VPS, run `mkdir -p ~/silkgate-install && cd ~/silkgate-install`. Run both blocks below in this same terminal. On ARM change `x86_64` to `arm64`. Continue only if the file shows `OK`.

```bash
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

Set up the same account, file locations and service as the installer. [Continue with the app port in step 1](#app-port).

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

## Command reference

On a systemd install, run commands marked `*` with `sudo -u silkgate` before the command and `--config /etc/silkgate/silkgate.toml` after it. Let systemd start `serve` so you don't start a second copy.

| Command | When to use it |
| --- | --- |
| `silkgate check` * | Check the config and read the certificate files. |
| `silkgate serve` * | Start the gateway and console in the foreground. |
| `silkgate healthcheck` * | Test the local listener. Exit code `0` means it answered. |
| `silkgate admin info` * | Find the console path and credential file. |
| `silkgate admin reset-password` * | Print a new password once. Add `--rotate-path` to change the URL too. |
| `silkgate admin rotate-path` * | Change only the console path. Update any separate Nginx location. |
| `silkgate geoip update` * | Download and check the IP databases. Optional `--base-url` selects the source. |
| `silkgate bots sync` * | Refresh configured crawler address lists now. |
| `silkgate top` * | Watch live traffic. Use `--once` for one snapshot, `--admin` and `--token` for remote access. |
| `silkgate init --nginx` | Print proxy settings. Choose `--caddy` or `--traefik` for those servers. |
| `silkgate nginx weave` | Build a runtime copy of the Nginx configuration. |
| `silkgate nginx supervise` | Run SilkGate and Nginx together. |
| `silkgate nginx healthcheck` | Check both processes in the combined image. |
| `silkgate version` / `silkgate help` | Print the version or usage. See also `silkgate admin help` and `silkgate nginx help`. |

After editing rules on disk or resetting the password from the terminal, use `sudo systemctl reload silkgate`. Changes to the listening address or certificate paths require `sudo systemctl restart silkgate`.

### Environment variables

Set these on the service or container. Overrides take priority over matching file settings. Keep secrets out of source control.

| Variable | Effect |
| --- | --- |
| `SILKGATE_BIND` | Listener (`server.bind`) |
| `SILKGATE_TARGET` | App address (`server.target`) |
| `SILKGATE_WORKERS` | Worker threads, 1–256. Automatically selected by default. |
| `SILKGATE_MASTER_SECRET` | Use a shared 32-byte key instead of the key file, encoded as 64 hex digits or Base64url. |
| `SILKGATE_ADMIN_TOKEN` | Full console API access (`admin.auth_token`) |
| `SILKGATE_METRICS_TOKEN` | Read-only monitoring (`admin.metrics_token`) |
| `SILKGATE_BYPASS_TOKEN` | Trusted server requests (`security.bypass_token`) |
| `SILKGATE_EVENT_LOG` | Event output, `off`, `file` or `stdout` |

### Installer settings

| Variable | Default |
| --- | --- |
| `SILKGATE_DOWNLOAD_BASE` | `https://silkgate.io/downloads` for archives and checksums |
| `SILKGATE_BIN_DIR` | `/usr/local/bin` for the executable |

### Combined Nginx image only

| Variable | Purpose or default |
| --- | --- |
| `SILKGATE_INITIAL_MODE` | First config creation only, `observe` unless set to `enforce`. |
| `SILKGATE_STATE_DIR` | Persistent files in `/var/lib/silkgate` |
| `SILKGATE_CONFIG` | `silkgate.toml` in the state directory |
| `SILKGATE_RUNTIME_DIR` | Temporary files in `/run/silkgate` |
| `SILKGATE_NGINX_CONF` | Input file, `/etc/nginx/nginx.conf` |
| `SILKGATE_NGINX_OUT_DIR` | Generated copy in the runtime directory's `nginx` folder |
| `SILKGATE_NGINX_BIN` | Path to the actual Nginx executable |
| `SILKGATE_AUTO_INJECT` | Automatically add checks to the runtime copy. `off` disables this. |
