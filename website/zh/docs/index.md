# 5 分钟快速安装与部署

假设你的博客跑在 `127.0.0.1:3000`。访客照常打开原来的网址，Nginx 会先把请求交给运行在 `127.0.0.1:8080` 的 SilkGate。

```text
安装前  浏览器 -> Nginx :443 -> 后端 :3000
安装后  浏览器 -> Nginx :443 -> SilkGate :8080 -> 后端 :3000
```

首次安装默认开启**观察模式**（`observe`）。网站的正常请求 100% 放行，规则原本会拦下或要求验证的请求只记日志。安装脚本不会改动正在运行的网站。先试通后端，再让 Nginx 把流量转过来。

装好后，日常改规则、加白名单、下载 IP 归属库（GeoIP），都能在内置的 **Web 控制台**里点几下完成，不用反复登录服务器改文件。

## 先看你的服务器属于哪一种

| 服务器现状 | 跟着哪几步做 |
| --- | --- |
| **方式 A（最常见）** 已装 Nginx，或用宝塔、1Panel 管理网站 | Nginx 继续管 `443` 和证书。做第 1、2A、3 步。 |
| **方式 B** 没有 Nginx，`443` 空着 | SilkGate 直接用你的证书提供 HTTPS。做第 1、2B、3 步。 |
| **方式 C** 用 Docker 或 Docker Compose 部署 | [直接看第 2C 步](#docker)，可以只换 Nginx 镜像，也可以单独跑一个容器。 |

方式 A 适合同一台机器上的 Nginx 和后端。面板里的 Nginx 如果跑在容器中，选 C。若 Nginx 直接提供静态文件或转发到多个服务，先看 [ForwardAuth](/zh/docs/modes#forwardauth)。

## 1. 登录服务器，安装并确认后端端口（A、B）

下面以使用 systemd 的 Ubuntu 或 Debian 为例。在**自己电脑**的终端里，把 `user` 和 `SERVER_IP` 换成云厂商给你的登录名和公网 IP。登录后，除非特别说明，命令都在服务器上执行。

```bash
ssh user@SERVER_IP
```

如果提示找不到 `curl` 或 `nano`，先执行 `sudo apt update && sudo apt install -y curl nano`。

脚本会校验下载文件，安装 `/usr/local/bin/silkgate`，创建 `silkgate` 账号并注册系统服务。首次安装会生成 `/etc/silkgate/silkgate.toml`，再次运行会保留已有配置。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

也可以跳过脚本，改用[手动下载和校验](#manual)。

### 确认后端端口 {#app-port}

看一下原来 Nginx 的 `proxy_pass`，或者后端启动日志里的端口号。把下方 `3000` 换成这个端口试一下。纯接口服务没有首页的话，改用你已有的路径，比如 `/health`。

```bash
sudo ss -ltnp
curl -i http://127.0.0.1:3000/
```

看到后端平时的响应就可以继续。若提示 `Connection refused`，先启动后端或核对端口。接下来打开刚生成的配置文件。

```bash
sudo nano /etc/silkgate/silkgate.toml
```

找到 `[server]`，**通常只要改 `target` 这一行**。把 `3000` 换成刚才试通的端口。比如 Flask 可能用 `5000`，FastAPI 可能用 `8000`。如果 Next.js 已经在 `3000` 上运行，这行就不用改。

```toml
target = "http://127.0.0.1:3000"
```

**`bind` 是 SilkGate 自己用的地址**。后面的配置都在原来对应的位置改，不要重复添加 `[server]` 或 `[tls]`。保留 `[security]` 下的 `protection_mode = "observe"`。在 nano 中按 **Ctrl+O**、**回车**保存，再按 **Ctrl+X** 退出。

## 2A. 继续用原来的 Nginx 和证书 {#nginx}

同机 Nginx 用默认的 `bind = "127.0.0.1:8080"` 即可。无需在安全组里向公网开放这个端口。

::: warning Spring Boot、Tomcat 或 Go 已经占了 8080？
后端不用动，写成 `target = "http://127.0.0.1:8080"`。把 SilkGate 改为 `bind = "127.0.0.1:18080"`。后面 Nginx 的 `proxy_pass`、本机测试和 SSH 隧道的**服务器端**也都用 `18080`。
:::

先别改 Nginx。[跳到第 3 步](#start)，启动并试通 SilkGate 后再按说明切换。

## 2B. 让 SilkGate 直接监听 443 {#https}

先把域名解析到服务器公网 IP。在云厂商的安全组和服务器防火墙里放行入站 TCP `443`。用 Certbot 做 HTTP 验证和续期时，也要开放 `80`，让 Certbot 能用它。已启用 UFW 的服务器可以这样设置。

```bash
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp
```

已有证书可跳过申请。若还没有，确认 `80` 没被占用，把 `example.com` 换成你的域名，按 [Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html#standalone) 的提示申请。

```bash
sudo apt update && sudo apt install -y certbot
sudo certbot certonly --standalone -d example.com
```

按 Certbot 显示的实际路径，替换下面两处 `example.com`。服务用低权限账号 `silkgate` 运行，通常读不到只有 root 能访问的 `/etc/letsencrypt/live`，所以给它单独复制一份。

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

再次执行 `sudo nano /etc/silkgate/silkgate.toml`。改好 `bind`，保留自己的 `target`，找到 `[tls]` 下的两行证书路径，去掉行首的 `#`。

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

这里监听 IPv4。证书每次续期后，再执行上面两条复制命令，然后运行 `sudo systemctl reload silkgate`。也可以把这三条命令写进 Certbot 的续期成功脚本。[继续第 3 步](#start)。

## 2C. 用 Docker 或 Docker Compose 部署 {#docker}

**Compose 里已经用了官方 Nginx 镜像？** 在原服务里，只把 `image: nginx:…` 那一行换成下面这行。Nginx 配置、端口和证书都不用改。

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

为了重建容器后还保留规则和账号，在该服务的 `volumes:` 下加一行 `- ./silkgate-state:/var/lib/silkgate`。在 Compose 文件所在目录执行下面两条命令，把 `web` 换成你的服务名。

```bash
docker compose up -d web
docker compose logs web
```

接着[看首次启动日志](#credentials)。镜像已经帮你配好了后台路径。

**只想单独跑 SilkGate 容器？** Linux VPS 上的后端如果跑在宿主机，用 [host 网络](https://docs.docker.com/engine/network/drivers/host/) 就能直接连到宿主机的 `127.0.0.1`。先按实际情况改后端端口和 SilkGate 端口，`SILKGATE_BIND` 保留本机地址。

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

两个卷分别保存控制台改过的配置以及密钥和登录信息。若后端也在容器里，见[容器之间怎么连接](/zh/docs/modes#containers)。接下来直接看 [Docker 输出的首次启动日志](#credentials)。

## 3. 启动服务、拿后台密码、确认部署成功 {#start}

**只有 A、B 需要执行这一步的 systemd 命令。** 用运行服务的账号检查配置和证书权限。

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

看到 `configuration OK` 和 `mode=observe` 就可以继续。`geoip=not-installed` 只表示还没下载可选的归属库。若检查失败，先[按报错排查](/zh/docs/faq#startup)。通过后启动服务，设置开机自启，查看最近 30 行日志。

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

### 保存自己的 Secret Path 和密码 {#credentials}

这是本机安装的示例。Docker 和直接监听 HTTPS 时，网址可能显示域名占位符，文件位置也可能不同。密码**只在首次创建时打印一次**，请妥善保存，别把日志截图发到群里。[找不到密码时可以重置](/zh/docs/faq#password)。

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

**直接监听 HTTPS 或用一体化 Nginx 镜像？** [直接去登录](#login)。方式 A 或独立容器请先在服务器上测试，再改 Nginx。记得换成自己的端口、域名和测试路径。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

应该能看到第 1 步里后端的正常响应。若返回 `502`，先核对 `target`。还没有域名或 Nginx，可以[用 SSH 隧道测试](#login)。

### 情况 A · Nginx 转发整个网站 {#whole-site}

用面板就打开对应网站的 Nginx 配置。用命令行可以先执行 `sudo nginx -T 2>&1 | less`，输入 `/example.com`（换成你的域名）并回车搜索，按 `q` 退出。把下面的路径换成实际站点文件，先备份到 Nginx 不会加载的目录。

```bash
site=/etc/nginx/sites-available/example.com
sudo cp "$site" "$HOME/site-before-silkgate.conf"
```

**修改前**，HTTPS 站点的 `server { }` 里，`location /` 直接指向后端。

```nginx
proxy_pass http://127.0.0.1:3000;
```

**修改后**，改为 `proxy_pass http://127.0.0.1:8080;`。为了支持 WebSocket，先执行 `sudo nano /etc/nginx/nginx.conf`，在 `http { }` 里加下面这段。如果已经定义了 `$connection_upgrade`，就不用重复加。

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

执行 `sudo nano "$site"` 回到站点配置，把下面的内容合并到已有的 `location /`，保留业务需要的其他设置。只有走这段配置的请求才会经过 SilkGate。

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

`Host` 和 `X-Forwarded-Proto` 告诉控制台你访问的域名和协议，登录或保存时才能核对来源。四行 `X-Silkgate-` 请求头把浏览器的连接特征和连接到 Nginx 的地址传过来，方便 SilkGate 识别同一个浏览器。

### 情况 B · 只转发部分路径，或用了 ForwardAuth {#partial}

如果 `location /` 已经把全站交给 SilkGate，跳过这段。否则在 HTTPS 的 `server` 中单独加一段转发后台。把占位符换成 **Secret Path** 中间的 18 位字符，两侧的斜杠要保留，`proxy_pass` 地址末尾不要加斜杠。

```nginx
location ^~ /<随机后台路径>/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $http_host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

只转发部分路径时，受保护的入口页、对应接口和 `/__silkgate/` 都要按全站示例转发。用 [ForwardAuth](/zh/docs/modes#forwardauth) 时，验证相关的路径按生成的配置处理。

### 检查并重载 Nginx {#reload}

```bash
sudo nginx -t && sudo systemctl reload nginx
```

若检查失败，按提示的文件名和行号修改，检查通过再重载。面板用户可用面板里的检查和重载按钮。若切换后网站打不开，在原终端用 `sudo cp "$HOME/site-before-silkgate.conf" "$site"` 恢复站点文件，再执行上面的命令。接着[登录控制台](#login)。

### 在自己电脑上登录控制台 {#login}

**别把日志里的 `127.0.0.1:8080` 直接粘进自己电脑的浏览器。** `127.0.0.1` 永远指当前这台机器。在服务器上它指服务器，在电脑上它指你的电脑。

有 HTTPS 就把 **Secret Path** 整段接在域名后面，末尾的斜杠别漏。例如 `https://你的域名/k9m2p4x8q1w5n3r64t/`。用 `sgadmin` 和日志里的密码登录，不需要另开后台端口。

**没有域名，想先试试？** 如果 SilkGate 监听本机 HTTP，在**自己电脑**上另开一个终端。把 `服务器IP` 换成公网 IP，把 `root` 换成平时用的 SSH 账号。连接后不要关这个窗口。

```bash
ssh -L 8080:127.0.0.1:8080 root@服务器IP
```

现在才可以在电脑上打开 `http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/`，路径换成你自己的。前一个端口是电脑上的端口。如果服务器用了 `18080`，只改命令里最后一个端口。

### 怎么确认我已经部署成功了？

1. 另开一个浏览器标签页，打开自己的网站，点几篇文章或几个页面，确认显示正常。用隧道测试就打开 `http://127.0.0.1:8080/`。
2. 马上回到 Web 控制台，刷新**流量总览**。看到**近 60 秒请求**数字上涨，就说明请求经过了 SilkGate。数字没动的话，试一个没被缓存的页面，再检查它走的是哪段 Nginx 配置。

::: warning 先放行非浏览器接口，再开正式防护
手机 App、微信小程序、支付宝、微信支付和 Stripe 的回调、合作方脚本都无法像浏览器那样验证。在**实时日志 → 仅观察**中展开认得的回调，点击**放行路径**。也可以把 `level = "exempt"` 规则放在 `/api/*` 和 `/*` 上面。后端仍要检查登录凭证和支付签名。

按[控制台四步操作](/zh/docs/onboarding)测试通过后，再切换到**正式防护**（`enforce`）。如果网页和 App 调用完全相同的地址，先看[共用接口怎么办](/zh/docs/configuration#shared-api)。
:::

## 手动下载安装包 {#manual}

用 `uname -m` 查看服务器的处理器类型，选对应的压缩包和校验清单。

| CPU | 文件 |
| --- | --- |
| Intel / AMD (`x86_64`) | [silkgate-linux-x86_64.tar.gz](https://silkgate.io/downloads/silkgate-linux-x86_64.tar.gz) |
| ARM (`aarch64`) | [silkgate-linux-arm64.tar.gz](https://silkgate.io/downloads/silkgate-linux-arm64.tar.gz) |
| SHA-256 | [SHA256SUMS](https://silkgate.io/downloads/SHA256SUMS) |

以下命令适用于**首次安装**的 Ubuntu 或 Debian。先执行 `mkdir -p ~/silkgate-install && cd ~/silkgate-install`，接下来两段命令在同一终端运行。ARM 机器把 `x86_64` 改为 `arm64`。确认校验结果是 `OK` 再继续。

```bash
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

下面会创建与安装脚本相同的账号、配置文件和系统服务。完成后[回到第 1 步确认端口](#app-port)。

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

## 命令行速查

带 `*` 的命令在脚本安装的服务器上要加 `--config /etc/silkgate/silkgate.toml`，前面加 `sudo -u silkgate`。`serve` 交给 systemd 运行，避免重复启动。

| 命令 | 什么时候用 |
| --- | --- |
| `silkgate check` * | 检查配置和证书是否能读取。 |
| `silkgate serve` * | 在前台运行网关和控制台。 |
| `silkgate healthcheck` * | 测试本机服务能否响应，退出码 `0` 表示正常。 |
| `silkgate admin info` * | 找回后台地址，查看凭据文件位置。 |
| `silkgate admin reset-password` * | 重置密码，新密码只显示一次。附加 `--rotate-path` 可同时换地址。 |
| `silkgate admin rotate-path` * | 只换后台路径。单独配过 Nginx 路径的也要同步改。 |
| `silkgate geoip update` * | 下载并校验 IP 归属库，可用 `--base-url` 指定下载源。 |
| `silkgate bots sync` * | 立即更新已配置的爬虫地址列表。 |
| `silkgate top` * | 实时查看流量。加 `--once` 只看一次，远程连接用 `--admin` 和 `--token`。 |
| `silkgate init --nginx` | 打印代理配置。用 Caddy 或 Traefik 时换成 `--caddy` 或 `--traefik`。 |
| `silkgate nginx weave` | 生成运行时使用的 Nginx 配置副本。 |
| `silkgate nginx supervise` | 同时运行 SilkGate 和 Nginx。 |
| `silkgate nginx healthcheck` | 检查一体化镜像里的两个服务。 |
| `silkgate version` / `silkgate help` | 查看版本或用法。另有 `silkgate admin help` 和 `silkgate nginx help`。 |

手动修改规则或在终端重置密码后，用 `sudo systemctl reload silkgate` 重新加载。改监听地址或证书路径后，用 `sudo systemctl restart silkgate` 重启。

### 环境变量

在服务或容器里设置，优先于文件中的对应值。不要把密钥提交到代码仓库。

| 变量 | 用途 |
| --- | --- |
| `SILKGATE_BIND` | 监听地址（`server.bind`） |
| `SILKGATE_TARGET` | 后端地址（`server.target`） |
| `SILKGATE_WORKERS` | 工作线程数，取值 1–256，默认自动选择。 |
| `SILKGATE_MASTER_SECRET` | 用共享的 32 字节密钥代替密钥文件，填 64 位十六进制或 Base64url 编码。 |
| `SILKGATE_ADMIN_TOKEN` | 完整管理权限（`admin.auth_token`） |
| `SILKGATE_METRICS_TOKEN` | 只读监控权限（`admin.metrics_token`） |
| `SILKGATE_BYPASS_TOKEN` | 自有服务免验密钥（`security.bypass_token`） |
| `SILKGATE_EVENT_LOG` | 事件日志输出，选 `off`、`file` 或 `stdout`。 |

### 安装脚本用到的变量

| 变量 | 默认值 |
| --- | --- |
| `SILKGATE_DOWNLOAD_BASE` | `https://silkgate.io/downloads`，下载压缩包和校验清单的地址 |
| `SILKGATE_BIN_DIR` | `/usr/local/bin`，安装程序的目录 |

### 仅限 Nginx 一体化镜像

| 变量 | 用途或默认值 |
| --- | --- |
| `SILKGATE_INITIAL_MODE` | 只在首次生成配置时生效，默认 `observe`，可选 `enforce`。 |
| `SILKGATE_STATE_DIR` | 持久化目录 `/var/lib/silkgate` |
| `SILKGATE_CONFIG` | 持久化目录下的 `silkgate.toml` |
| `SILKGATE_RUNTIME_DIR` | 临时目录 `/run/silkgate` |
| `SILKGATE_NGINX_CONF` | 原始配置 `/etc/nginx/nginx.conf` |
| `SILKGATE_NGINX_OUT_DIR` | 临时目录的 `nginx` 子目录，存放生成的副本。 |
| `SILKGATE_NGINX_BIN` | Nginx 程序的实际路径 |
| `SILKGATE_AUTO_INJECT` | 默认自动在配置副本中加入验证，设成 `off` 可关闭。 |
