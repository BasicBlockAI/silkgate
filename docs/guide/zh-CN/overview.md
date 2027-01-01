# 在第一台 Linux 服务器上用 SilkGate

[English](../en/overview.md) | 简体中文

SilkGate 装在网站后端前面，访客继续使用原来的网址。  
首次安装默认开启**观察模式**（`observe`），只记录哪些请求会触发规则，不弹验证，不按规则拦截。  
安装脚本不会修改你现有的网站配置。  
先在服务器上试通 SilkGate，再把网站流量转过来。  
网关和 Web 控制台在同一个程序里，不需要另外安装数据库。

```text
安装前  浏览器 → Nginx :443 → 网站后端 :3000
安装后  浏览器 → Nginx :443 → SilkGate :8080 → 网站后端 :3000
```

## 选一种安装方式

| 服务器现状 | 跟着哪一节做 |
| --- | --- |
| 已经有 Nginx，网站能正常打开 | [路线 A · 保留 Nginx](#nginx)，最常见 |
| 没有 Nginx，`443` 端口空着 | [路线 B · 直接提供 HTTPS](#https) |
| 使用 Docker 或 Docker Compose | [路线 C · 容器部署](#docker) |

只做其中一条。下面以 Ubuntu 或 Debian 为例，假设网站后端已经在运行。已经装过旧版本？直接看[平滑升级（不丢配置、密码和访客会话）](#upgrade)。

> [!TIP]
> **网站前面已经套了 Cloudflare、阿里云 CDN 或腾讯云 EdgeOne？** 可以继续保留 CDN。登录控制台后，打开「**防护策略 → 高级设置 → CDN 与可信反向代理**」，点选 **Cloudflare** 预设（国内 CDN 填入回源网段和访客 IP 请求头），让 SilkGate 识别真实访客 IP。由 CDN 负责 HTTPS 时，SilkGate 会利用可获得的浏览器请求特征核对 Cookie。

先在**自己电脑上**打开终端。Windows 可以用 PowerShell，macOS 可以用“终端”。把 `user` 和 `SERVER_IP` 换成服务器的登录账号和公网 IP。

```bash
ssh user@SERVER_IP
```

登录后，下面的命令都在**服务器上**执行，直到文中明确让你回到自己电脑。

缺少工具时先安装：

```bash
sudo apt update && sudo apt install -y curl nano less
```

> [!TIP]
> **第一次用 nano？** 用方向键移动光标，直接打字或粘贴就能修改。按 Ctrl+W 搜索内容。修改完成后按 Ctrl+O（字母 O）、回车保存，再按 Ctrl+X 退出。

<a id="nginx"></a>

## 路线 A · 已经有 Nginx

原来的 Nginx 继续管理域名、HTTPS 和证书。你只需要让它把请求先交给 SilkGate。

下面假设 Nginx 和网站后端都运行在宿主机上。Nginx 在容器里的话，选路线 C。

<a id="app-port"></a>

### 1. 找到当前网站的配置和后端端口

```bash
sudo nginx -T 2>&1 | less
```

输入 `/example.com` 搜索自己的域名，按回车。按 `n` 可以查看下一处匹配。

找到监听 `443` 的 `server`，看看 `location /` 里面的 `proxy_pass`。例如：

```nginx
proxy_pass http://127.0.0.1:3000;
```

这里的 `3000` 就是后端端口。

输入 `?^# configuration file`，按回车向上查找当前配置文件名。记下类似 `/etc/nginx/sites-enabled/example.com` 的路径，按 `q` 退出。

先试一下后端。把域名、端口换成你自己的。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

没有首页的话，把 `/` 换成一个能正常访问的接口，例如 `/health`。

看到网站平时的响应再继续。提示 `Connection refused` 时，先用 `sudo ss -ltnp` 检查端口和后端进程。

### 2. 安装 SilkGate，填写后端地址

[安装脚本](../../../website/public/install.sh)会校验安装包，创建服务账号、配置文件和 systemd 服务。已有配置会保留。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
```

找到已有的 `[server]`，把 `target` 改成刚才试通的地址。

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

`bind` 是 SilkGate 自己监听的地址。`target` 是你的网站后端地址。

如果后端已经在用 `8080`，让后端继续用它，把 SilkGate 改到 `18080`。

```toml
[server]
bind = "127.0.0.1:18080"
target = "http://127.0.0.1:8080"
```

后面测试 SilkGate 和修改 Nginx 时也要用 `18080`。

直接修改原来的配置，别重复添加 `[server]`。保留 `[security]` 下的 `protection_mode = "observe"`。

按 **Ctrl+O**、**回车**、**Ctrl+X** 保存退出。

<a id="start"></a>

### 3. 启动，先从服务器访问一次

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

看到 `configuration OK` 和 `mode=observe` 再继续。`geoip=not-installed` 不影响启动。

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

保存日志里的 **`Secret Path`、`Username` 和 `Password`**。初始密码只在创建时打印一次。

现在把请求发给 SilkGate。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

应该能看到第 1 步里的正常响应。

如果返回 `502`，先检查 `target`。如果连不上 `8080`，检查 `bind` 和启动日志。**试通之前先别动 Nginx。**

<a id="whole-site"></a>

### 4. 备份并修改当前网站的 Nginx 配置

把下面第一行换成第 1 步找到的路径。

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

备份只做一次，保留这个终端窗口，方便随时恢复。

在 HTTPS 的 `server` 中找到已有的 `location /`，把原来的后端地址改为 SilkGate 地址，补齐下面的设置。保留网站原有的超时、上传大小等配置。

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

普通网页、JSON 接口和 AI 聊天的流式回复（SSE）用这段就够了。不要添加第二个 `location /`，也不要在 `proxy_pass` 地址末尾加 `/`。

> [!TIP]
> **如果网站用到了 WebSocket 实时连接，再额外加上这 4 行。**
>
> 如果当前站点文件是由 `http` 直接引入的，把下面这段放在同一个文件顶部、所有 `server` 外面。已经定义过 `$connection_upgrade` 就不用再加。
>
> ```nginx
> map $http_upgrade $connection_upgrade {
>     default upgrade;
>     ''      '';
> }
> ```
>
> 然后把 `location /` 中的 `proxy_set_header Connection "";` 替换成下面两行：
>
> ```nginx
> proxy_set_header Upgrade    $http_upgrade;
> proxy_set_header Connection $connection_upgrade;
> ```
>
> `map` 不能放在 `server` 或 `location` 里面。

<a id="partial"></a>

如果网站还有其他独立的 `location`，只有实际转发到 SilkGate 的请求才会经过它。只接入部分路径或使用 ForwardAuth 时，参照[代理配置说明](configuration.md#nginx)设置入口页、接口、验证路径和后台路径。

<a id="reload"></a>

### 5. 检查并重载 Nginx

按 **Ctrl+O**、**回车**、**Ctrl+X** 保存退出，然后执行：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

看到 `test is successful` 并且重载没有报错，打开自己的网站确认能正常访问。

如果检查失败，按报错的文件名和行号修改。重新编辑用 `sudo nano "$site"`，不要重新覆盖备份。

### 6. 接入第二个域名

只有一个网站就跳过。假设第二个站点是 `chat.example.com`，后端在 `8000` 端口。在 `/etc/silkgate/silkgate.toml` 末尾加上（也可以登录控制台后，直接在「**防护策略 → 路由规则 → 新增站点**」中添加）：

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

1. 执行 `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`，检查并重新读取配置。
2. 在服务器上运行 `curl -i -H 'Host: chat.example.com' http://127.0.0.1:8080/`，确认看到第二个后端的正常响应。
3. 备份第二个站点的 Nginx 配置。按第 4 步配置 `location /`，将请求转发到 `http://127.0.0.1:8080`，并设置相同的请求头。
4. 执行 `sudo nginx -t && sudo systemctl reload nginx`，再用浏览器打开第二个网站。

**路线 A 完成。** [登录控制台，验证流量](#login)。

<a id="https"></a>

## 路线 B · 没有 Nginx，直接提供 HTTPS

先把域名的 A 记录指向服务器公网 IPv4 地址，在云服务器安全组和服务器防火墙里放行 TCP `443`（想顺带把 `http://` 自动跳转到 `https://` 时把 TCP `80` 也一并放行）。

### 1. 检查后端，安装 SilkGate

在**服务器上**执行：

```bash
sudo ss -ltnp
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

确认 `443` 没有被占用，自己的后端也能正常响应，再安装。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

### 2. 开启内置 Let's Encrypt 自动证书（或使用已有证书）

打开 `/etc/silkgate/silkgate.toml`：

```bash
sudo nano /etc/silkgate/silkgate.toml
```

- **自动申请 Let's Encrypt 证书（`acme_enabled = true`，免装 Certbot）**：把 `example.com` 换成你的公网域名，`target` 换成自己的后端地址。只要公网 `443` 请求直接到达 SilkGate（前面没有另一层 CDN 或代理先解开 HTTPS），只开放 `443` 端口也可通过 `TLS-ALPN-01` 完成签发：

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

- **使用已有 PEM 证书（或泛域名 `*.example.com` 证书）**：先把证书链和私钥复制给 `silkgate` 服务账号读取：

```bash
sudo install -o silkgate -g silkgate -m 0644 /你的证书路径/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 /你的私钥路径/privkey.pem /etc/silkgate/privkey.pem
```

然后在 `[tls]` 下改为填 `cert_file = "/etc/silkgate/fullchain.pem"` 与 `key_file = "/etc/silkgate/privkey.pem"`。手动管理的证书每次续期后，需要重新执行上面两条 `sudo install` 命令并运行 `sudo systemctl reload silkgate`。

### 3. 检查并启动 HTTPS

保留观察模式，保存退出后检查配置并启动：

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

保存日志中的 **`Secret Path`、`Username` 和 `Password`**。开启 `acme_enabled = true` 后，首次启动会向证书机构发起验证（可用 `sudo journalctl -u silkgate -f` 查看进度，也可在控制台「**防护策略 → 高级设置 → 直连 HTTPS 与自动证书**」查看剩余天数、报错原因并点击「**立即重试**」），后续续期会自动加载，无需重启。签发完成后测试 HTTPS：

```bash
curl -i --resolve example.com:443:127.0.0.1 https://example.com/
```

要添加第二个 HTTPS 域名，在控制台或 `silkgate.toml` 的 `[[sites]]` 中填入 `host` 和 `target` 即可；开启 `acme_enabled = true` 时会自动为新增的具体公网域名申请与续期证书（详见[第二个 HTTPS 域名的接入步骤](../../../website/zh/docs/index.md#https-multi-site)）。

**路线 B 完成。** [登录控制台，验证流量](#login)。

<a id="docker"></a>

## 路线 C · Docker 或 Docker Compose

下面两种方法选一种。命令都在**服务器上**执行。

### C1. Compose 里已经有 Nginx

进入原来的 Compose 项目目录。下面假设文件叫 `compose.yaml`，Nginx 服务叫 `web`。实际名称不同就替换掉。

```bash
docker compose config --services
cp -p compose.yaml "$HOME/compose-before-silkgate.yaml"
nano compose.yaml
```

把 Nginx 服务的 `image:` 改为：

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

在已有的 `volumes:` 下面增加一行：

```yaml
- ./silkgate-state:/var/lib/silkgate
```

这个目录会保存配置、密钥和登录信息。保留现有的端口、证书和 Nginx 配置挂载。

保存后只更新 Nginx 服务。

```bash
docker compose config -q && docker compose up -d --no-deps web
docker compose ps
docker compose logs web
```

等容器启动，打开原来的网站确认访问正常。保存日志里的 **`Secret Path`、`Username` 和 `Password`**。

一体化镜像已经配置好了后台路径。

**C1 完成。** [登录控制台，验证流量](#login)。

### C2. 单独运行 SilkGate 容器

下面假设后端运行在 Linux 宿主机上。先确认后端能正常访问。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

根据实际情况修改后端端口。后端已经使用 `8080` 时，把 `SILKGATE_BIND` 改成 `127.0.0.1:18080`。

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

保存日志里的 **`Secret Path`、`Username` 和 `Password`**，确认经过 SilkGate 后仍然能看到后端的正常响应。

如果只想先试用，可以直接使用下面的 SSH 隧道。此时容器只接收本机请求。

如果宿主机上的 Nginx 已经在提供网站服务，执行：

```bash
sudo nginx -T 2>&1 | less
```

搜索自己的域名，向上找到 `# configuration file` 后面的站点文件路径。按 `q` 退出，替换下面第一行的路径。

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

修改已有的 `location /`，保留其他业务设置。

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
> 只有 WebSocket 网站需要另外配置升级请求。在由 `http` 直接引入的站点文件顶部、`server` 外添加下面的 `map`。已有定义就跳过。
>
> ```nginx
> map $http_upgrade $connection_upgrade {
>     default upgrade;
>     ''      '';
> }
> ```
>
> 把 `proxy_set_header Connection "";` 替换为：
>
> ```nginx
> proxy_set_header Upgrade    $http_upgrade;
> proxy_set_header Connection $connection_upgrade;
> ```

保存退出后执行：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

如果后端也运行在容器里，参照[容器网络配置](configuration.md#docker)填写后端地址。

<a id="login"></a>

## 登录 Web 控制台，验证流量

<a id="credentials"></a>

### 找到后台地址和初始密码

首次启动日志里有这样几行：

```text
Admin URL   : http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/
Secret Path : /k9m2p4x8q1w5n3r64t/
Username    : sgadmin
Password    : V8rP2xQ7mK4wN9sF3tY6
```

- `Secret Path` 是你的随机后台路径，复制时保留两边的 `/`。
- `Username` 是登录账号。
- `Password` 是初始密码，只在首次创建时打印一次。

上面是示例，请用自己日志里的值。不要公开这段日志。

### 在自己电脑上打开控制台

有 HTTPS 域名的话，把 `Secret Path` 直接接在网站域名后面。

```text
https://example.com/k9m2p4x8q1w5n3r64t/
```

输入日志里的用户名和密码登录。

**为什么不能直接打开日志里的 `127.0.0.1:8080`？**

因为 `127.0.0.1` 指当前这台机器。在服务器上它指服务器，在你电脑的浏览器里它指你的电脑。

还没有域名，使用本机 HTTP 监听方式的话，在**自己电脑上另开一个终端**，执行：

```bash
ssh -N -L 8080:127.0.0.1:8080 user@SERVER_IP
```

保持连接，窗口没有输出也没关系。

现在可以打开 `http://127.0.0.1:8080/` 访问网站，再接上自己的 `Secret Path` 打开控制台。

如果服务器上的 SilkGate 用的是 `18080`，只需要把命令里最后一个端口改成 `18080`。不要向公网开放这个端口。

### 确认部署成功

1. 打开控制台的**流量总览**，记一下**近 60 秒请求**的数字。
2. 另开一个标签页，访问自己的网站，打开几个页面或调用一个接口。
3. 确认返回内容正常，再回到控制台刷新。

**网站能正常使用，刚才产生的请求也能在控制台里看到，说明这条访问路径已经接入成功。**

统计卡片下方的**分时流量趋势**可以查看全站或某个域名过去 `1 小时`、`6 小时`、`24 小时`、`7 天` 的流量，重启后也不会清空；点击任意一根柱子可查询对应时段已保存的请求日志。日志文件默认关闭，需要保留超过最近 200 条的历史记录并导出 CSV / JSONL 时，到「**防护策略 → 高级设置 → 请求审计与安全事件日志（JSONL）**」开启本地轮转文件（保存在硬盘上的日志在控制台中显示为「**落盘请求审计**」）。

如果数字没变，试一个没有被缓存的页面，再检查 Nginx 实际使用的 `location`。通过 SSH 隧道测试时，只能确认本机转发正常，公网接入还要用实际域名验证。

### 什么时候可以开启正式防护？

建议先观察一段时间，重点测试登录、支付回调、手机 App、小程序和定时任务。

这些请求里有不少无法完成浏览器验证。在**实时日志 → 仅观察**中找到确认过的请求，展开后点击**放行路径**。测试通过再开启正式防护（`enforce`）。

开启后，普通浏览器通常能在后台完成验证。再次访问时，浏览器会带上已经通过验证的 Cookie。你也可以按浏览器会话限制接口调用次数、把主要访客地区以外的访问设为点击验证，或者为搜索爬虫和训练爬虫分别设置规则。

用户登录、权限检查和支付验签仍然由你的应用负责。详细配置见[放行清单和路由示例](configuration.md)。

<a id="upgrade"></a>

## 平滑升级（不丢配置、密码和访客会话）

升级会保留原有的 `silkgate.toml`、`admin.cred`、`master.key`（尚未过期的访客 Cookie 继续有效）、`telemetry.json` 趋势数据、离线 `.mmdb` 归属库与 `acme/` 证书：

- **Linux（`install.sh`）**：重新运行 `curl -fsSL https://silkgate.io/install.sh | sudo sh`。脚本会先把旧程序备份为 `/usr/local/bin/silkgate.prev`，并用新版程序检查现有配置；检查未通过会自动恢复旧程序、不重启运行中的服务，检查通过后才重启已运行的 `silkgate` 服务（现有长连接可能需要重连）。
- **Docker**：拉取新镜像后，继续挂载原来的 `/etc/silkgate` 和 `/var/lib/silkgate` 数据卷重建容器即可。

需要退回上一版 Linux 可执行文件时，执行：

```bash
sudo install -m 0755 /usr/local/bin/silkgate.prev /usr/local/bin/silkgate && sudo systemctl restart silkgate
```

<a id="rollback"></a>

## 10 秒切回原状与卸载

### 使用宿主机 Nginx

在原来的服务器终端里恢复备份。

```bash
sudo cp "$HOME/site-before-silkgate.conf" "$site" &&
sudo nginx -t &&
sudo systemctl reload nginx
```

如果重新登录过，先执行 `site=/etc/nginx/sites-enabled/example.com`，换成自己的站点路径。

确认网站已经恢复，再停止 SilkGate。不要在 Nginx 仍然指向 SilkGate 时先把它关掉。

### SilkGate 直接监听 HTTPS

```bash
sudo systemctl disable --now silkgate
```

这会关闭 HTTPS 入口并释放 `443` 端口。后端仍然在原来的端口运行。

### 使用 Docker Compose

在原来的项目目录中恢复配置，再重建原来的 Nginx 服务。

```bash
cp "$HOME/compose-before-silkgate.yaml" compose.yaml &&
docker compose config -q &&
docker compose up -d --no-deps web
```

### 卸载程序

通过安装脚本或压缩包安装的服务：

```bash
sudo systemctl disable --now silkgate
sudo rm -f /etc/systemd/system/silkgate.service
sudo rm -f /usr/local/bin/silkgate
sudo systemctl daemon-reload
```

独立 Docker 容器：

```bash
docker stop silkgate
docker rm silkgate
```

这些命令会保留配置、密钥和登录数据，方便以后恢复。

<a id="manual"></a>

## 手动下载压缩包安装

如果不想执行安装脚本，可以用下面的命令代替安装步骤。适用于首次安装的 Ubuntu 或 Debian 服务器。

执行 `uname -m` 查看处理器类型。`x86_64` 使用下面的默认文件名，`aarch64` 把文件名里的 `x86_64` 改成 `arm64`。

```bash
mkdir -p ~/silkgate-install && cd ~/silkgate-install
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

确认校验结果是 `OK`，再在同一个终端执行：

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

看到版本号后，按所选路线修改配置并启动服务。

## 常用命令和环境变量

| 想做什么 | 在服务器上执行 |
| --- | --- |
| 查看运行状态 | `sudo systemctl status silkgate` |
| 查看启动日志 | `sudo journalctl -u silkgate -n 50 --no-pager` |
| 检查配置 | `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml` |
| 找回后台地址 | `sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml` |
| 重置后台密码 | `sudo -u silkgate silkgate admin reset-password --config /etc/silkgate/silkgate.toml` |
| 下载 IP 归属库 | `sudo -u silkgate silkgate geoip update --config /etc/silkgate/silkgate.toml` |
| 修改规则或 `[[sites]]`、更换证书、重置密码后重载配置 | `sudo systemctl reload silkgate` |
| 修改 `bind` 或从 HTTP 改为 HTTPS 后重启 | `sudo systemctl restart silkgate` |

环境变量会覆盖配置文件中的对应设置。

| 环境变量 | 用途 |
| --- | --- |
| `SILKGATE_BIND` | SilkGate 监听地址 |
| `SILKGATE_TARGET` | 网站后端地址 |
| `SILKGATE_WORKERS` | 工作线程数，默认自动选择 |
| `SILKGATE_MASTER_SECRET` | 共享主密钥 |
| `SILKGATE_ADMIN_TOKEN` | 管理权限令牌 |
| `SILKGATE_METRICS_TOKEN` | 只读监控令牌 |
| `SILKGATE_BYPASS_TOKEN` | 自有服务免验密钥 |
| `SILKGATE_EVENT_LOG` | 请求日志输出方式（`off`、`file` 或 `stdout`） |
| `SILKGATE_LOG_SCOPE` | 请求日志记录范围（`security`、`blocked` 或 `all`） |
| `SILKGATE_LOG_DETAIL` | 请求日志详细程度（`minimal`、`standard` 或 `forensic`） |
| `SILKGATE_AUTO_INJECT_SDK` | 自动向网页 `<head>` 注入 `sdk.js`（`true` 或 `false`） |
| `SILKGATE_TRUST_CLOUDFLARE_IPS` | 自动信任 Cloudflare 官方回源网段（`true` 或 `false`） |
| `SILKGATE_ALERTS_ENABLED` | 开启后台异常告警检查（`true` 或 `false`） |
| `SILKGATE_ALERT_WEBHOOK_URL` | 群机器人或自建 Webhook 接收地址 |
| `SILKGATE_ALERT_SECRET` | 机器人加签密钥或 `HMAC-SHA256` 签名密钥 |
| `SILKGATE_ALERT_SMTP_HOST` | SMTP 发信服务器域名或 IP |
| `SILKGATE_ALERT_SMTP_USER` | SMTP 登录账号 |
| `SILKGATE_ALERT_SMTP_PASSWORD` | SMTP 密码或客户端授权码 |
| `SILKGATE_ALERT_EMAIL_TO` | 告警收件人邮箱（多个用英文逗号分隔） |

完整的命令行和环境变量说明见[官网安装文档](https://silkgate.io/zh/docs/)。想了解请求在程序内部怎么处理，可以阅读[架构说明](../../architecture.md)。
