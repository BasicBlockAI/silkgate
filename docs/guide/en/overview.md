# SilkGate on your first Linux VPS

English | [简体中文](../zh-CN/overview.md)

Suppose you run a blog or a chat app. You want search engines to find it, readers to open it normally and scripts to stop running up your API bill. SilkGate sits in front of your app and decides which requests need a browser check. Your app keeps handling sign-in, permissions and payment verification.

```text
Before   Browser -> Nginx :443 -> App :3000
After    Browser -> Nginx :443 -> SilkGate :8080 -> App :3000
```

## What changes for visitors?

- **First visit.** In Enforce, the browser usually completes a short background check. If more confirmation is needed, the visitor can click, tap or use the keyboard.
- **Next page.** The browser sends a cookie showing it passed. It usually keeps working when a phone moves from Wi-Fi to 5G.
- **Search results.** SilkGate checks crawler names against DNS or trusted addresses. You can allow indexing while refusing recognized training crawlers.
- **Paid API calls.** Optional limits count each browser session separately. Roommates on campus Wi-Fi don't share a quota. For single-use request signatures, add one script to your page.

The gateway and Web Console run in one executable without a separate database. Verified visitors receive your original HTML, scripts and JSON. Chat replies can stream as they arrive, and WebSocket connections can stay open. Keep your existing CDN or provider's bandwidth protection if you rely on it.

## Five-minute quickstart

This example assumes a running app and Ubuntu or Debian with systemd. For Docker, [start with the container instructions](configuration.md#docker). The [full walkthrough](https://silkgate.io/docs/) also covers manual downloads and certificates.

### 1. Find your app

In your laptop terminal, log in using the username and IP from your VPS provider. Run subsequent commands on the VPS.

```bash
ssh user@SERVER_IP
```

Use the port from your app log or Nginx `proxy_pass`. Replace `3000` below as needed. FastAPI often uses `8000` and Flask often uses `5000`. Check a working API path if you don't have a homepage.

```bash
sudo ss -ltnp
curl -i http://127.0.0.1:3000/
```

### 2. Install and edit one line

If you need the tools, run `sudo apt update && sudo apt install -y curl nano`. The [installer](../../../website/public/install.sh) checks the archive and sets up the service account, configuration file and systemd unit. It preserves an existing config.

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
```

In `[server]`, set `target` to the working address from step 1. `bind` is where SilkGate receives traffic. Keep the rest of the generated file, including `protection_mode = "observe"`.

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

If your app already uses `8080`, set `target` to `http://127.0.0.1:8080` and `bind` to `127.0.0.1:18080`. Use `18080` for the local test and Nginx. Press **Ctrl+O**, **Enter**, then **Ctrl+X**.

### 3. Start and test locally

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

Look for `configuration OK` and `mode=observe`. Observe records possible rule violations and passes site traffic through without challenging or blocking it.

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

Save the **Secret Path**, username `sgadmin` and first password privately. The password is only printed at creation. Check that the next command returns the same page as in step 1. Use your own domain.

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

### 4. Connect Nginx and sign in

Follow the [Nginx example](configuration.md#nginx) and test before reloading. With no Nginx, you can [serve HTTPS directly](configuration.md#https). Open `https://example.com/k9m2p4x8q1w5n3r64t/` using **your domain and Secret Path**, including the last slash.

The log's `127.0.0.1` means the VPS. To try the local HTTP setup without a domain, run this **on your laptop** and keep it open.

```bash
ssh -L 8080:127.0.0.1:8080 user@SERVER_IP
```

Now use `http://127.0.0.1:8080/` on the laptop and append your secret path for the console. Keep the local port private.

### 5. Check the result

Open two pages, then refresh **Overview** in the console. **Requests · 60s** should rise. You can edit rules, download GeoIP and review traffic here without SSH.

**Before Enforce**, test mobile clients, callbacks and scheduled jobs. Follow the [exemption checklist and route recipes](configuration.md). For implementation details see the [architecture guide](../../architecture.md).
