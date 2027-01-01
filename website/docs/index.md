# 5-Minute Quickstart & Setup

SilkGate sits in front of your app. Visitors keep using the same URL.  
A fresh install starts in **Observe** mode (`observe`). It logs what the rules would challenge or block and lets those requests through.  
The installer leaves your existing Nginx configuration alone.  
You'll test SilkGate on the server before sending visitors through it.  
Once it's running, you can manage rules, exempt paths and review traffic in the Web Console.

```text
Before  Browser → Nginx :443 → App :3000
After   Browser → Nginx :443 → SilkGate :8080 → App :3000
```

## Choose one setup

| What's running on your server? | Which setup to use |
| --- | --- |
| Nginx already serves your site | **[A · Keep Nginx and your certificate](#nginx)**. This is the most common setup. |
| No Nginx, and port `443` is free | **[B · Let SilkGate serve HTTPS](#https)** |
| Docker or Docker Compose | **[C · Run SilkGate in Docker](#docker)** |

**Follow just one setup.** Each one takes you through to signing in. Already running SilkGate? Jump to [upgrading without losing settings or sessions](#upgrade).

::: tip Using Cloudflare, Alibaba Cloud CDN or Tencent EdgeOne?
You can keep your CDN enabled. Once you sign in to the console, open **Policy Studio → Advanced settings → CDN & trusted reverse proxies** and select **Cloudflare** (or add your CDN's origin-facing CIDRs and visitor-IP header) so SilkGate sees each visitor's real IP. When the CDN terminates HTTPS, SilkGate verifies pass cookies using the browser traits available to it.

Requests served directly from a CDN cache do not reach SilkGate, so bypass shared CDN caching for pages that require verification, protected APIs and personalized responses. Do not force-cache `/__silkgate/*` or the console path; preserve SilkGate's cache headers. See [CDN setup](/docs/modes#cdn).
:::

The examples use Ubuntu or Debian. Setups A and B use systemd. We'll assume your app is already running, your domain is `example.com` and your app listens on port `3000`. Substitute your own domain and port throughout.

**First time logging in to a server?** Open PowerShell on Windows or Terminal on macOS or Linux. Replace `user` with your SSH username and `SERVER_IP` with the server's public IP address.

```bash
ssh user@SERVER_IP
```

Once you're connected, run the commands **on the server** until the guide tells you to switch back to your computer.

If `curl`, `nano` or `less` is missing, install them first.

```bash
sudo apt update && sudo apt install -y curl nano less
```

::: tip New to nano?
Use the arrow keys to move, Backspace to delete, and type or paste to edit. Press **Ctrl+W**, type what you're looking for and press **Enter** to search.

To save, press **Ctrl+O** (the letter O), then **Enter** to confirm the filename. Press **Ctrl+X** to exit. To discard your changes, press **Ctrl+X**, then **N**.
:::

## A · Keep your existing Nginx setup {#nginx}

Nginx keeps handling HTTPS and your certificate. You'll edit your site's configuration to send requests through SilkGate.

This setup assumes Nginx and your app run on the same server. If Nginx runs in a container, use setup C.

For several domains, connect the first one below. Then follow [step A6](#nginx-multi-site) to add the others. If Nginx serves static files or sends different paths to different apps, use [ForwardAuth](/docs/modes#forwardauth) to keep those rules.

### A1. Find your site configuration and app port {#app-port}

Run this **on the server**.

```bash
sudo nginx -T 2>&1 | less
```

1. Type `/example.com`, substituting your domain, and press Enter.
2. Find the `server_name` that contains your domain. If this block just redirects to HTTPS, press `n` to find the next match. Look for the `server` block that listens on `443`.
3. Find `location /` and note the address after `proxy_pass`.
4. Type `?^# configuration file` and press Enter to search backward for the filename. Note the path, then press `q` to quit.

For example, you might find this filename:

```nginx
# configuration file /etc/nginx/sites-enabled/example.com:
```

And this upstream address:

```nginx
proxy_pass http://127.0.0.1:3000;
```

Here the app listens on port `3000`. Call it directly so you know what a working response looks like.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

If your app doesn't have a homepage, replace `/` with a working endpoint such as `/health`.

You should see the usual page, JSON response or redirect. If you get `Connection refused`, check that the app is running and that you're using the right port.

```bash
sudo ss -ltnp
```

### A2. Install SilkGate and set the app address

Run this **on the server**.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

The installer verifies the download, installs the executable, creates a `silkgate` service account and registers a systemd service. It creates a configuration file on the first install and preserves existing settings on subsequent runs.

Open the configuration file.

```bash
sudo nano /etc/silkgate/silkgate.toml
```

Find `[server]` and set `target` to the app address you just tested. If your app runs on `3000`, both lines may already be correct.

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

- `bind` is where SilkGate listens. Nginx will send requests here.
- `target` is the address of your existing app.

Edit these lines in place. Don't add a second `[server]` section. Leave `protection_mode = "observe"` under `[security]`.

**Already using port `8080` for your app?** Keep the app where it is and put SilkGate on `18080`.

```toml
[server]
bind = "127.0.0.1:18080"
target = "http://127.0.0.1:8080"
```

If you make this change, use `18080` in the SilkGate test and the Nginx `proxy_pass` below.

Press **Ctrl+O**, **Enter**, then **Ctrl+X**. SilkGate listens only on the local machine. Leave `8080` and `18080` closed to the internet.

### A3. Start SilkGate and test it locally {#start}

Check the configuration as the account that runs the service.

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

Look for `configuration OK` and `mode=observe`. The message `geoip=not-installed` just means you haven't downloaded the optional IP database yet.

If the check fails, fix the reported error before continuing. See [startup troubleshooting](/docs/faq#startup) if you need help.

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

**Save the `Secret Path`, `Username` and `Password` from the log now.** SilkGate prints the initial password only when it creates the account.

Repeat the earlier request using the same domain and path, this time through SilkGate on port `8080`.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

You should get the same response you saw in A1.

- `Connection refused` means nothing is listening at that address. Check the startup log and `bind`.
- `502 Bad Gateway` usually means SilkGate can't reach your app. Check `target` and try the app directly again.

**Leave Nginx alone until this test passes.** Visitors are still using the original setup.

### A4. Back up and edit your site's Nginx configuration {#whole-site}

Replace the first line with the actual path you found in A1. Keep the backup in your home directory so Nginx won't load it as another site configuration.

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

Keep this SSH session open. You can use `$site` to restore the file later. Make the backup only once so you don't overwrite the original.

Find the existing `location /` in the HTTPS `server` block. It probably contains a line like this:

```nginx
proxy_pass http://127.0.0.1:3000;
```

Point it at SilkGate and merge in the proxy settings below. Update any matching directives already in the file. Keep settings your app needs, such as upload limits and timeouts.

**This configuration covers regular web pages, JSON APIs and streaming responses such as AI chat over SSE.**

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

Don't add a second `location /`. Leave the `proxy_pass` address without a trailing slash.

`proxy_buffering off` lets streamed responses reach the browser as they arrive. `Host` and `X-Forwarded-Proto` tell the console which domain and protocol the visitor used. The four `X-Silkgate-` headers pass along details about the browser's connection.

::: tip If your site uses WebSockets, add these four lines
Skip this for regular pages, JSON and SSE.

If Nginx includes your site file directly inside `http { }`, you can put this at the **top of the same site file, outside all `server` blocks**. Skip the map if `$connection_upgrade` is already defined.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

Then **replace** `proxy_set_header Connection "";` in `location /` with these two lines:

```nginx
proxy_set_header Upgrade    $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```

A `map` belongs at the `http` level. It can't go inside `server` or `location`. If your site file is included inside a `server` block, put the map in an existing file included at the `http` level. Back up that file before editing it.
:::

Press **Ctrl+O**, **Enter**, then **Ctrl+X** to save and exit.

### Only sending some paths through SilkGate? {#partial}

**Skip this section if the `location /` above handles your whole site.**

For a partial setup, send the protected entry page, its API endpoints and `/__silkgate/` through SilkGate. Add a separate location inside the HTTPS `server` block so you can reach the console too.

Replace the entire `/k9m2p4x8q1w5n3r64t/` below with the `Secret Path` from your startup log, including both slashes.

```nginx
location ^~ /k9m2p4x8q1w5n3r64t/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Forwarded-Host  $http_host;
    proxy_set_header Forwarded         "";
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

For [ForwardAuth](/docs/modes#forwardauth), use the verification locations in the generated configuration.

### A5. Check and reload Nginx {#reload}

Run this **on the server**.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Look for `syntax is ok` and `test is successful`. If the reload completes without errors, open your site.

If the configuration check fails, the reload won't run. Fix the file and line shown in the error, then try again. Use `sudo nano "$site"` to reopen the file without overwriting your backup.

If the site stops working after the reload, [restore the original configuration](#rollback).

### A6. Add another domain {#nginx-multi-site}

**Skip this section if this server runs only one site.**

One SilkGate service can handle requests from several Nginx sites. This also works for proxy sites configured through 1Panel or aaPanel.

In this example, `example.com` uses port `3000`, already set in `[server].target`. The second site, `chat.example.com`, uses port `8000`.

1. Open `/etc/silkgate/silkgate.toml`. Add a `[[sites]]` block for the second domain as shown below (or after signing into the Web Console, add it directly under **Policy Studio → Route rules → Add site**). Domains without a matching entry continue to use `[server].target`.

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

2. Run these commands one at a time. If the configuration check succeeds, reload SilkGate and test the second domain locally. Wait until you see the second app’s usual response before changing Nginx.

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl reload silkgate
curl -i -H 'Host: chat.example.com' http://127.0.0.1:8080/
```

3. Back up the second site's Nginx configuration. Follow [step A4](#whole-site) to point its `location /` to `http://127.0.0.1:8080` and copy the same headers. Run `sudo nginx -t && sudo systemctl reload nginx`. Then open the second site in your browser.

To give one domain its own rate limit or exemption, enter it in **Domain (optional)** on the rule in the Web Console. In TOML, add `host = "chat.example.com"` to that `[[routes]]` entry.

If Nginx serves a site's static files directly, follow the [ForwardAuth instructions](/docs/modes#forwardauth).

**Setup A is complete.** [Sign in and check your traffic](#login).

## B · Let SilkGate serve HTTPS {#https}

Use this setup if your app is running, you don't have Nginx and port `443` is free. SilkGate can request and renew a **Let's Encrypt** certificate automatically (no Certbot needed), or use PEM certificate files you already have. To add another domain on the same port, follow [step B5](#https-multi-site).

### B1. Check your domain, ports and app

Point your domain's A record at the server's public IPv4 address. Allow incoming TCP traffic on port `443` (and port `80` if you also want automatic `http://` → `https://` redirects) in your cloud firewall and on the server.

If you use UFW, allow both ports:

```bash
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp
```

Run these commands **on the server**.

```bash
sudo ss -ltnp
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

Check two things before continuing.

- Nothing else is listening on `443`. If Nginx already uses it, choose setup A.
- Your app returns its usual response. Substitute its actual port for `3000`. If it has no homepage, use a working endpoint.

Install SilkGate.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

### B2. Choose automatic Let's Encrypt or existing certificate files

- **Option 1 (Automatic Let's Encrypt, no Certbot):** Continue to **B3** and enable Let's Encrypt. SilkGate requests and renews the certificate without Certbot. Port `443` alone is sufficient (`TLS-ALPN-01`) as long as public HTTPS validation connections reach SilkGate directly without another CDN or proxy terminating TLS in front; when port `80` is also open, SilkGate answers `HTTP-01` and redirects `http://` to `https://`.
- **Option 2 (Use your own PEM certificate or a wildcard `*.example.com` certificate):** Copy your fullchain and private key to `/etc/silkgate/` so the unprivileged `silkgate` service account can read them:

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /path/to/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /path/to/privkey.pem /etc/silkgate/privkey.pem
```

### B3. Set the app address and HTTPS settings

```bash
sudo nano /etc/silkgate/silkgate.toml
```

Find the existing `[server]` and `[tls]` sections and edit them in place.

**If using Option 1 (automatic Let's Encrypt):** replace `example.com` with your actual public domain (you can list several, such as `["example.com", "www.example.com"]`):

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

`acme_email = "ops@example.com"` is optional under `[tls]`. It is submitted as ACME account contact information; Let's Encrypt no longer sends expiry reminder emails, so check certificate status and remaining validity in the Web Console.

**If using Option 2 (manual PEM files):** point `cert_file` and `key_file` to the files you copied in B2 instead:

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

Set `target` to the app address you tested in B1. Leave `protection_mode = "observe"` under `[security]`.

Press **Ctrl+O**, **Enter**, then **Ctrl+X** to save and exit.

### B4. Start SilkGate and test HTTPS

Check the configuration before starting.

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

Continue when you see `configuration OK` and `mode=observe`. The message `geoip=not-installed` is fine.

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

Save the **`Secret Path`, `Username` and `Password`** from the log. The initial password is printed only when the account is created.

If you enabled `acme_enabled = true`, initial certificate issuance waits for validation by Let's Encrypt. Follow progress with `sudo journalctl -u silkgate -f`. Make sure DNS points to this server (including IPv6 if you publish an `AAAA` record) and public port `443` reaches SilkGate directly. Once the console is reachable, you can inspect certificate status, remaining validity and any error—or click **Retry now**—under **Policy Studio → Advanced settings → Standalone HTTPS** ([troubleshooting](/docs/faq#acme)). Test HTTPS from the server once issued:

```bash
curl -i --resolve example.com:443:127.0.0.1 https://example.com/
```

If you get the same response as in B1, SilkGate is serving your app over HTTPS.

::: tip Automatic vs. manual certificate renewals
With `acme_enabled = true`, SilkGate stores certificates under `/var/lib/silkgate/data/acme/` and renews them automatically before expiry without restarting.

If you used manual `cert_file` and `key_file` copies (Option 2), repeat the two `sudo install` copy commands in B2 after renewing your certificate and run `sudo systemctl reload silkgate`.
:::

### B5. Add another HTTPS domain {#https-multi-site}

**Skip this section if this server serves only one domain.**

During the HTTPS handshake, SilkGate uses SNI to choose a certificate. After receiving the HTTP request, it matches the request's domain against `[[sites]]` to choose the backend. Point the new domain's DNS A record at this server first. This example adds `chat.example.com` backed by port `8000`.

- **With `acme_enabled = true`:** You don't need to edit `acme_domains` or copy certificate files. Add the new domain in the Web Console (**Policy Studio → Route rules → Add site**) or add a `[[sites]]` entry in `/etc/silkgate/silkgate.toml`:

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

As soon as you save in the console (or run `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`), SilkGate automatically obtains and renews a Let's Encrypt certificate for `chat.example.com` in the background. (Wildcard entries like `*.example.com` still require manual `cert_file` and `key_file` paths.)

- **With manual PEM files:** Copy the new certificate and private key into `/etc/silkgate/` with `sudo install` (`0644` / `0600` owned by `silkgate:silkgate`), include `cert_file` and `key_file` on that `[[sites]]` block, and run `sudo systemctl reload silkgate`.

Test the new domain locally once issued:

```bash
curl -i --resolve chat.example.com:443:127.0.0.1 https://chat.example.com/
```

**Setup B is complete.** [Sign in and check your traffic](#login).

## C · Run SilkGate in Docker {#docker}

Choose one of the following.

| Your current setup | What to do |
| --- | --- |
| A Compose service already uses the official Nginx image | C1. Replace that service's image. |
| You want a standalone container and your app runs on the Linux host | C2. Start a separate SilkGate container. |

Run the Docker commands **on the server**. These instructions assume Docker is installed and your account can run `docker`.

### C1. Replace the Nginx image in Compose

Open your existing Compose project directory and list the services.

```bash
docker compose config --services
```

The examples use a file named `compose.yaml` and an Nginx service named `web`. Substitute your own names if you use something like `docker-compose.yml` and `nginx`.

Back up the file before editing it.

```bash
cp -p compose.yaml "$HOME/compose-before-silkgate.yaml"
nano compose.yaml
```

Find your Nginx service and replace its `image: nginx:...` line with:

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

Under the service's existing `volumes:`, add this line at the same indentation as the other mounts.

```yaml
- ./silkgate-state:/var/lib/silkgate
```

If the service has no `volumes:` section, add one at the same level as `image:`.

```yaml
volumes:
  - ./silkgate-state:/var/lib/silkgate
```

Keep the existing ports, certificates and Nginx configuration mounts. The `silkgate-state` directory preserves your rules, keys and sign-in details when you recreate the container.

Save the file, check the Compose configuration and update just the Nginx service.

```bash
docker compose config -q && docker compose up -d --no-deps web
docker compose ps
docker compose logs web
```

Recreating the Nginx container can briefly interrupt connections. Once it's running, open your usual site and check that it loads.

Save the **`Secret Path`, `Username` and `Password`** from the log. The combined image sets up console routing for you.

**Setup C1 is complete.** [Sign in and check your traffic](#login).

### C2. Run a standalone SilkGate container

This example assumes your app runs on the Linux host. With [host networking](https://docs.docker.com/engine/network/drivers/host/), the container can reach services on the host's `127.0.0.1`.

First, check the app directly from the server.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

Replace `3000` with your app's actual port. If the app already uses `8080`, change `SILKGATE_BIND` below to `127.0.0.1:18080`.

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest
```

The first volume preserves your configuration. The second keeps your keys and sign-in details. If the app also runs in a container, see [Docker networking](/docs/modes#containers) for the network and app address settings.

Read the first startup log and save the **`Secret Path`, `Username` and `Password`**.

```bash
docker logs silkgate
```

Check that requests reach your app through the container.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

You should get the same response as before. If you get a `502`, check `SILKGATE_TARGET`.

**No domain or Nginx yet?** Use the SSH tunnel in the sign-in section below to try the site and console from your computer. Public traffic won't be going through SilkGate yet.

**Already running Nginx on the host?** Run the following on the server.

```bash
sudo nginx -T 2>&1 | less
```

Search for your domain with `/example.com`. Find the site listening on `443`, then type `?^# configuration file` to search backward for its filename. Press `q` to quit.

Replace the first line below with the actual path. Back up the file before editing it.

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

Merge the following settings into the existing `location /`. Keep any other settings your app needs. If you chose `18080` for the container, update `proxy_pass` accordingly.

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

::: tip Only needed for WebSockets
If `$connection_upgrade` isn't already defined, add these four lines at the top of a site file included directly inside `http`, outside the `server` blocks.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

Replace `proxy_set_header Connection "";` in `location /` with:

```nginx
proxy_set_header Upgrade    $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```
:::

Save the file, check the configuration and reload Nginx.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Once the check passes and Nginx reloads, open your usual site and make sure it works.

## Sign in to the Web Console and check your traffic {#login}

### Find your console URL and password {#credentials}

The first startup log contains a message like the one below. The path and password shown here are examples.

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

Save these three values.

| Log field | What to keep |
| --- | --- |
| `Secret Path` | Your randomly generated console path, including both slashes. |
| `Username` | Your sign-in name, `sgadmin` in this example. |
| `Password` | Your initial password. SilkGate prints it only when it creates the account. |

Keep this part of the log private. If you can't find the password, [reset the administrator password](/docs/faq#password).

### If you have an HTTPS domain

Open a browser **on your computer**. Append the `Secret Path` from your log to your site's domain.

For example, if your site is `https://example.com` and your path is `/k9m2p4x8q1w5n3r64t/`, your console URL is:

```text
https://example.com/k9m2p4x8q1w5n3r64t/
```

Use your own domain and path, including the final slash. Sign in with the username and password from your log.

All domains on one SilkGate instance share a console on the site’s HTTPS port. Append `Secret Path` to any domain that forwards console requests to SilkGate.

### If you want to try it without a domain

**Don't paste the log's `http://127.0.0.1:8080/...` URL straight into your computer's browser.**

`127.0.0.1` always refers to the machine you're using. On the server it means the server. In your browser it means your own computer.

If you're using the local HTTP listener in setup A or C2, SSH can connect the two.

Open **another terminal on your computer**. Use your usual SSH username and server IP address.

```bash
ssh -N -L 8080:127.0.0.1:8080 user@SERVER_IP
```

The terminal may stay blank after you connect. That's expected. Leave it open.

You can now open these addresses in your browser.

- Site: `http://127.0.0.1:8080/`
- Console: `http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/`, with your own path.

The first `8080` is the port on your computer. The last one is the port on the server. If SilkGate listens on `18080` on the server, use:

```bash
ssh -N -L 8080:127.0.0.1:18080 user@SERVER_IP
```

Press **Ctrl+C** when you're done to close the tunnel.

### How do I know it's working?

1. Open **Overview** in the Web Console and note the **Requests · 60s** count.
2. Open your site in another browser tab. Visit a few pages or call a working API endpoint.
3. Check that the pages, sign-in flow and API responses work as usual. If you run a chat app, send a message and check that the reply streams as it arrives.
4. Go back to the console, refresh and check whether **Requests · 60s** has gone up.

**If the site works and you can see the traffic you just generated, those requests are going through SilkGate.**

Below the top counters, the **Traffic trends** chart shows traffic for all sites or one domain over `1h`, `6h`, `24h` or `7d` and keeps it across restarts. Select a bar to search saved request logs for that period. File logging is off by default; enable rotating `.jsonl` / `.gz` files under **Policy Studio → Advanced settings → Request Audit & Event Logs (JSONL)** when you need searchable history or CSV/JSONL exports.

If the counter stays flat, try a page your browser or CDN hasn't cached. If it still doesn't move, check which Nginx `location` actually handles that page.

A test through the SSH tunnel confirms that the local setup works. To check the public route, repeat the test using your usual HTTPS domain.

::: warning Before you switch to Enforce
Leave the site in Observe for a while and review the requests that would trigger a browser check.

Mobile apps, mini-programs, payment webhooks, partner scripts and scheduled jobs usually can't complete a browser check. In **Live Inspector → Observed**, expand a request you recognize and click **Exempt path**.

If you're editing rules by hand, put the appropriate `level = "exempt"` rules above broader matches such as `/api/*` and `/*`. Keep checking credentials and payment signatures in your app.

Follow the [console walkthrough](/docs/onboarding) before switching to **Enforce** (`enforce`). If your website and mobile app share an endpoint, read [handling shared APIs](/docs/configuration#shared-api) first.
:::

## Upgrade to a new version without losing settings or sessions {#upgrade}

Upgrading preserves all five local state files automatically:

- `silkgate.toml` (sites, routes, crawler rules and comments)
- `admin.cred` (your `Secret Path` and console password)
- `master.key` (preserves existing visitor passes that have not expired)
- `telemetry.json` and `events.jsonl` (`24h` / `7d` traffic charts and request logs)
- `silkgate-*.mmdb` and `acme/` (offline GeoIP databases and issued HTTPS certificates)

### Linux binary (`install.sh`)

Re-run the same installer command **on the server**:

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

When an existing installation is detected, `install.sh` leaves `/etc/silkgate/silkgate.toml` untouched, backs up the previous executable to `/usr/local/bin/silkgate.prev`, and checks your configuration with the new binary first. A failed check restores the previous binary without restarting the running service; a successful check restarts `silkgate` if the service is active (existing connections may need to reconnect).

To roll back to the previous binary version in one command:

```bash
sudo install -m 0755 /usr/local/bin/silkgate.prev /usr/local/bin/silkgate && sudo systemctl restart silkgate
```

### Docker Compose (`silkgate-nginx` C1)

In your Compose directory (keeping your `./silkgate-state:/var/lib/silkgate` volume mount):

```bash
docker compose pull web && docker compose up -d --no-deps web
```

### Standalone Docker container (C2)

Pull the new image and recreate the container with the same `-v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data` volumes:

```bash
docker pull ghcr.io/basicblockai/silkgate:latest
docker stop silkgate && docker rm silkgate
# Re-run your `docker run ...` command from C2 with the same two `-v` volume mounts
```

## Roll back in 10 seconds or uninstall {#rollback}

If something breaks after the switch, restore the original route first. Once the site works again, you can decide whether to uninstall SilkGate.

### Setup A or C2 · Restore the original Nginx configuration

Run this in the **same SSH session** you used to edit the site.

```bash
sudo cp "$HOME/site-before-silkgate.conf" "$site" &&
sudo nginx -t &&
sudo systemctl reload nginx
```

If you've opened a new SSH session, set the site filename again first.

```bash
site=/etc/nginx/sites-enabled/example.com
```

Then run the restore command above. If you edited any additional configuration files, restore their backups too.

Open your site and check that it works. Once Nginx sends requests directly to your app again, you can stop SilkGate.

### Setup B · Stop the HTTPS listener

```bash
sudo systemctl disable --now silkgate
```

This frees port `443` and takes the HTTPS endpoint offline. Your app keeps running on its own port. If the site needs to remain available over HTTPS, have another HTTPS service ready to take over.

### Setup C1 · Restore the original Compose image

Run the following in your original Compose project directory. Substitute your actual filename and service name.

```bash
cp "$HOME/compose-before-silkgate.yaml" compose.yaml &&
docker compose config -q &&
docker compose up -d --no-deps web
```

Compose recreates the original Nginx service using your backup. Your `silkgate-state` directory stays in place.

### Uninstall a script or archive installation

Once your site no longer depends on SilkGate, run these commands **on the server**.

```bash
sudo systemctl disable --now silkgate
sudo rm -f /etc/systemd/system/silkgate.service
sudo rm -f /usr/local/bin/silkgate
sudo systemctl daemon-reload
```

This keeps `/etc/silkgate`, `/var/lib/silkgate` and the service account so you can restore the installation later. Protect the configuration directory if it contains certificates or private keys.

### Remove a standalone Docker container

```bash
docker stop silkgate
docker rm silkgate
```

This removes the container and keeps the `silkgate-config` and `silkgate-data` volumes.

## Install from a downloaded archive {#manual}

Use these commands in place of `curl ... | sudo sh` in setup A or B if you prefer to install the files yourself. They assume a fresh installation on Ubuntu or Debian.

Check your processor type **on the server**.

```bash
uname -m
```

| Output | Download |
| --- | --- |
| `x86_64`, Intel or AMD | [silkgate-linux-x86_64.tar.gz](https://silkgate.io/downloads/silkgate-linux-x86_64.tar.gz) |
| `aarch64`, ARM | [silkgate-linux-arm64.tar.gz](https://silkgate.io/downloads/silkgate-linux-arm64.tar.gz) |
| SHA-256 checksums | [SHA256SUMS](https://silkgate.io/downloads/SHA256SUMS) |

Run the following blocks in the same terminal. On ARM, change `x86_64` to `arm64` in the first block.

```bash
mkdir -p ~/silkgate-install && cd ~/silkgate-install
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

**Continue only if the archive's filename is followed by `OK`.** If verification fails, download the files again before extracting anything.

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

Once you see the version number, the executable, service account and configuration file are ready. Continue with the app address and certificate settings for your chosen setup, then check the configuration and start the service. You can skip the installer.

## Command reference

Run these commands on the server.

For installations made with the script or archive above, commands marked `*` need the `silkgate` account and the configuration file path. For example, the full command to look up your console address is:

```bash
sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml
```

| Command | What it does |
| --- | --- |
| `silkgate check` * | Check the configuration and certificate permissions. |
| `silkgate serve` * | Run the gateway and console in the foreground. Let systemd handle this on a service installation. |
| `silkgate healthcheck` * | Check the local listener. Exit code `0` means it answered. |
| `silkgate admin info` * | Show the console URL and credential file location. |
| `silkgate admin reset-password` * | Reset the password and print it once. Add `--rotate-path` to change the console path too. |
| `silkgate admin rotate-path` * | Change just the console path. Update any separate Nginx location for the console. |
| `silkgate geoip update` * | Download and verify the IP databases. Use `--base-url` to select a download source. |
| `silkgate bots sync` * | Refresh the configured crawler address lists immediately. |
| `silkgate top` * | Watch live traffic. Use `--once` for a snapshot or `--admin` and `--token` for remote access. |
| `silkgate init --nginx` | Print proxy settings. Use `--caddy` or `--traefik` for those servers. |
| `silkgate nginx weave` | Generate a runtime copy of the Nginx configuration. |
| `silkgate nginx supervise` | Run SilkGate and Nginx together. |
| `silkgate nginx healthcheck` | Check both services in the combined image. |
| `silkgate version` | Print the installed version. |
| `silkgate help` | Show available commands. See also `silkgate admin help` and `silkgate nginx help`. |

### Common service commands

| Task | Command |
| --- | --- |
| Check service status | `sudo systemctl status silkgate` |
| Read the last 50 log lines | `sudo journalctl -u silkgate -n 50 --no-pager` |
| Follow the log until you press Ctrl+C | `sudo journalctl -u silkgate -f` |
| Reload after editing rules or `[[sites]]`, replacing certificates, or resetting the password | `sudo systemctl reload silkgate` |
| Restart after changing `bind` or switching from HTTP to HTTPS | `sudo systemctl restart silkgate` |
| Stop the service | `sudo systemctl stop silkgate` |

## Environment variables

Set these on the systemd service or container. Environment variables take precedence over the corresponding file settings. Keep passwords and keys out of source control.

| Variable | Purpose |
| --- | --- |
| `SILKGATE_BIND` | Listening address, `server.bind`. |
| `SILKGATE_TARGET` | App address, `server.target`. |
| `SILKGATE_WORKERS` | Worker threads, from 1 to 256. Selected automatically by default. |
| `SILKGATE_MASTER_SECRET` | Shared 32-byte master key, encoded as 64 hexadecimal digits or Base64url. |
| `SILKGATE_ADMIN_TOKEN` | Full administrative access, `admin.auth_token`. |
| `SILKGATE_METRICS_TOKEN` | Read-only monitoring access, `admin.metrics_token`. |
| `SILKGATE_BYPASS_TOKEN` | Secret for exempting trusted service requests, `security.bypass_token`. |
| `SILKGATE_EVENT_LOG` | Request log destination, `logging.event_log`. Choose `off`, `file` or `stdout`. |
| `SILKGATE_LOG_SCOPE` | Recorded requests, `logging.scope`. Choose `security`, `blocked` or `all`. |
| `SILKGATE_LOG_DETAIL` | Log record detail, `logging.detail`. Choose `minimal`, `standard` or `forensic`. |
| `SILKGATE_AUTO_INJECT_SDK` | Automatic `<head>` `sdk.js` injection (`true` or `false`), `security.auto_inject_sdk`. |
| `SILKGATE_TRUST_CLOUDFLARE_IPS` | Trust official Cloudflare edge CIDRs (`true` or `false`), `server.trust_cloudflare_ips`. |
| `SILKGATE_ALERTS_ENABLED` | Master switch for anomaly alerts (`true` or `false`), `alerts.enabled`. |
| `SILKGATE_ALERT_WEBHOOK_URL` | Webhook destination URL, `alerts.webhook_url`. |
| `SILKGATE_ALERT_SECRET` | Webhook bot or `HMAC-SHA256` signing secret, `alerts.secret`. |
| `SILKGATE_ALERT_SMTP_HOST` | Outbound SMTP server hostname or IP, `alerts.email.smtp_host`. |
| `SILKGATE_ALERT_SMTP_USER` | SMTP login username, `alerts.email.username`. |
| `SILKGATE_ALERT_SMTP_PASSWORD` | SMTP password or app authorization code, `alerts.email.password`. |
| `SILKGATE_ALERT_EMAIL_TO` | Comma-separated alert recipient email addresses, `alerts.email.to` (also enables email alerts when `smtp_host` is set). |

### Installer variables

| Variable | Default and purpose |
| --- | --- |
| `SILKGATE_DOWNLOAD_BASE` | `https://silkgate.io/downloads` for archives and checksums. |
| `SILKGATE_BIN_DIR` | `/usr/local/bin` for the executable. |

### Combined Nginx image only

| Variable | Default and purpose |
| --- | --- |
| `SILKGATE_INITIAL_MODE` | Mode used when creating the first configuration. Defaults to `observe`. Also accepts `enforce`. |
| `SILKGATE_STATE_DIR` | Persistent storage directory. Defaults to `/var/lib/silkgate`. |
| `SILKGATE_CONFIG` | Configuration file. Defaults to `silkgate.toml` in the state directory. |
| `SILKGATE_RUNTIME_DIR` | Temporary directory. Defaults to `/run/silkgate`. |
| `SILKGATE_NGINX_CONF` | Original Nginx configuration. Defaults to `/etc/nginx/nginx.conf`. |
| `SILKGATE_NGINX_OUT_DIR` | Generated configuration directory. Defaults to the `nginx` subdirectory of the runtime directory. |
| `SILKGATE_NGINX_BIN` | Path to the Nginx executable. |
| `SILKGATE_AUTO_INJECT` | Adds verification to the runtime configuration copy automatically. Set to `off` to disable it. |
