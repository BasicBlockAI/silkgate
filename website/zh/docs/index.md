# 5 分钟快速安装与部署

SilkGate 装在网站后端前面，访客照常打开原来的网址。  
首次安装默认开启**观察模式**（`observe`），只记日志，不弹验证，不按规则拦截请求。  
安装脚本不会修改你现有的 Nginx 配置。  
我们会先在服务器上试通 SilkGate，再把网站流量转过来。  
装好后，改规则、加白名单、查看访问记录都可以在 Web 控制台里完成。

```text
安装前  浏览器 → Nginx :443 → 网站后端 :3000
安装后  浏览器 → Nginx :443 → SilkGate :8080 → 网站后端 :3000
```

## 先选一条路线

| 你的服务器现状 | 安装路线 |
| --- | --- |
| 已经有 Nginx，网站能正常打开 | **[路线 A · 保留现有 Nginx 和证书](#nginx)**，最常见 |
| 没有 Nginx，服务器的 `443` 端口空着 | **[路线 B · 让 SilkGate 直接提供 HTTPS](#https)** |
| 已经在用 Docker 或 Docker Compose | **[路线 C · 使用容器部署](#docker)** |

**只做其中一条。** 每条路线走到最后，都可以直接登录控制台。已经装过旧版本？直接看[平滑升级（不丢配置、密码和访客会话）](#upgrade)。

::: tip 网站前面已经套了 Cloudflare、阿里云 CDN 或腾讯云 EdgeOne，还能用吗？
可以继续保留 CDN。登录控制台后，打开「**防护策略 → 高级设置 → CDN 与可信反向代理**」点选 **Cloudflare** 预设（国内 CDN 填入回源网段和访客 IP 请求头），让 SilkGate 识别真实访客 IP。由 CDN 负责 HTTPS 时，SilkGate 会利用可获得的浏览器请求特征核对 Cookie。

CDN 直接返回缓存时，请求不会到达 SilkGate。需要验证的页面、受保护接口和用户专属内容应绕过共享缓存；后台和 `/__silkgate/*` 也不要设置强制缓存，保留 SilkGate 返回的缓存头。详见 [CDN 配置说明](/zh/docs/modes#cdn)。
:::

下面以 Ubuntu 或 Debian 为例。路线 A、B 使用 systemd 管理服务。假设你的网站后端已经在运行，域名是 `example.com`，后端端口是 `3000`。照着操作时，换成你自己的域名和端口。

**第一次登录服务器？** 在自己电脑上打开终端。Windows 可以打开 PowerShell，macOS 可以打开“终端”。把 `user` 换成服务器的登录账号，`SERVER_IP` 换成公网 IP。

```bash
ssh user@SERVER_IP
```

登录成功后，下面的命令都在**服务器上**执行，直到文中明确说要回到自己电脑。

如果提示找不到 `curl`、`nano` 或 `less`，先安装这几个工具。

```bash
sudo apt update && sudo apt install -y curl nano less
```

::: tip 第一次用 nano 编辑文件？
用方向键移动光标，按退格键删除，直接打字或粘贴就能修改。按 **Ctrl+W**，输入要找的内容，再按回车搜索。

改完按 **Ctrl+O**（字母 O），按**回车**确认保存，再按 **Ctrl+X** 退出。想放弃修改就按 **Ctrl+X**，然后按 **N**。
:::

## 路线 A · 服务器上已有 Nginx {#nginx}

Nginx 继续负责 HTTPS 和证书。我们只改当前网站的配置，让它把请求交给 SilkGate。

下面假设 Nginx 和网站后端都运行在这台服务器上。如果 Nginx 在容器里，请选路线 C。

有多个域名时，先按下文接好第一个，再按 [A6 步骤](#nginx-multi-site)接入其他域名。如果 Nginx 直接提供静态文件，或把不同路径转给不同后端，可以用 [ForwardAuth](/zh/docs/modes#forwardauth)保留原来的规则。

### A1. 找到网站配置和后端端口 {#app-port}

在**服务器上**执行：

```bash
sudo nginx -T 2>&1 | less
```

1. 输入 `/example.com`，把域名换成你自己的，按回车搜索。
2. 找到包含你域名的 `server_name`。如果当前这一段只负责跳转到 HTTPS，按 `n` 找下一处，直到看到监听 `443` 的 `server`。
3. 看看里面的 `location /`，记下 `proxy_pass` 后面的地址。
4. 输入 `?^# configuration file`，按回车向上查找文件名。记下这一行里的文件路径，按 `q` 退出。

例如，你可能会看到：

```nginx
# configuration file /etc/nginx/sites-enabled/example.com:
```

以及：

```nginx
proxy_pass http://127.0.0.1:3000;
```

这说明网站后端用的是 `3000` 端口。先直接访问它，记住正常返回的内容。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

如果网站没有首页，就把 `/` 换成一个你知道能访问的路径，比如 `/health`。

看到平时的网页、JSON 或预期的跳转，就可以继续。如果提示 `Connection refused`，先检查后端有没有启动、端口有没有填错。

```bash
sudo ss -ltnp
```

### A2. 安装 SilkGate，填上后端地址

在**服务器上**执行：

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

安装脚本会校验下载文件，安装程序，创建 `silkgate` 服务账号和 systemd 服务。首次安装会生成配置文件，再次运行会保留已有配置。

打开配置文件：

```bash
sudo nano /etc/silkgate/silkgate.toml
```

找到 `[server]`，把 `target` 改成刚才试通的后端地址。后端正好用 `3000` 的话，下面两行通常都不用改。

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

- `bind` 是 SilkGate 自己监听的地址，Nginx 稍后会把请求发到这里。
- `target` 是你原来的网站后端地址。

在原来的位置修改这两行，别再添加一段 `[server]`。保留 `[security]` 下的 `protection_mode = "observe"`。

**如果后端已经占用了 `8080`**，让后端继续用原来的端口，把 SilkGate 改到 `18080`。

```toml
[server]
bind = "127.0.0.1:18080"
target = "http://127.0.0.1:8080"
```

这样改过之后，下面测试 SilkGate 的命令和 Nginx 的 `proxy_pass` 都要用 `18080`。

按 **Ctrl+O**、**回车**、**Ctrl+X** 保存退出。SilkGate 只监听本机地址，不需要在云服务器安全组里开放 `8080` 或 `18080`。

### A3. 启动 SilkGate，先在服务器上试一次 {#start}

先用运行服务的账号检查配置。

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

看到 `configuration OK` 和 `mode=observe` 就可以继续。`geoip=not-installed` 只表示还没下载可选的 IP 归属库。

如果检查失败，先按报错修改配置，也可以看[启动问题排查](/zh/docs/faq#startup)。

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

**现在就保存日志里的 `Secret Path`、`Username` 和 `Password`。** 初始密码只在创建时打印一次，后面登录控制台要用。

再用刚才的域名和路径访问一次，这次把端口换成 SilkGate 的 `8080`。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

应该能看到和 A1 一样的正常响应。

- `Connection refused` 说明 SilkGate 没有在这个端口监听。检查启动日志和 `bind`。
- `502 Bad Gateway` 通常说明 SilkGate 连不上后端。检查 `target`，再直接访问一次后端。

**这一步没试通，就先别改 Nginx。** 现在访客仍然走原来的线路。

### A4. 备份并修改当前网站的配置 {#whole-site}

把下面第一行换成 A1 找到的实际文件路径。备份放在自己的主目录里，避免 Nginx 把备份也当成网站配置加载。

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

保留这个 SSH 窗口，稍后恢复配置时还会用到 `$site`。备份只做一次，以免覆盖原来的文件。

找到 HTTPS 站点里已有的 `location /`。原来通常有这样一行：

```nginx
proxy_pass http://127.0.0.1:3000;
```

把它改为指向 SilkGate，再补齐下面的代理设置。已有的同名指令直接修改，保留网站原有的上传大小、超时等业务设置。

**普通网页、JSON 接口、AI 聊天的流式回复（SSE）用下面这段就够了。**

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

不要再添加第二个 `location /`。`proxy_pass` 末尾不要多写 `/`。

`proxy_buffering off` 让流式回复能边生成边显示。`Host` 和 `X-Forwarded-Proto` 让控制台知道访客使用的域名和协议。四个 `X-Silkgate-` 请求头用来传递浏览器的连接信息。

::: tip 如果你的网站用到了 WebSocket 实时连接，再额外加上这 4 行
普通网页、JSON 和 SSE 可以跳过这里。

如果当前站点文件由 Nginx 的 `http { }` 直接引入，通常可以把下面这段放在**同一个站点文件的最上面、所有 `server { }` 外面**。已经定义过 `$connection_upgrade` 就不用再加。

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

然后在刚才的 `location /` 里，把 `proxy_set_header Connection "";` **替换成**下面两行：

```nginx
proxy_set_header Upgrade    $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```

`map` 只能放在 `http` 这一层，不能塞进 `server` 或 `location`。如果你的站点文件是在 `server` 内部引入的，就把 `map` 放到已有的、由 `http` 引入的配置文件中，修改前也要备份。
:::

按 **Ctrl+O**、**回车**、**Ctrl+X** 保存退出。

### 只想接入部分路径？ {#partial}

**整个网站都走上面的 `location /`，可以跳过这一小节。**

如果只接入部分页面，需要让受保护的入口页、对应接口和 `/__silkgate/` 都经过 SilkGate。还要在 HTTPS 的 `server { }` 里单独加一段，让浏览器能打开控制台。

把下面的 `/k9m2p4x8q1w5n3r64t/` 整段换成启动日志里的 `Secret Path`，保留前后的斜杠。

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

使用 [ForwardAuth](/zh/docs/modes#forwardauth) 时，验证相关路径按生成的配置处理。

### A5. 检查配置，让 Nginx 开始转发 {#reload}

在**服务器上**执行：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

看到 `syntax is ok` 和 `test is successful`，并且重载没有报错，就可以打开自己的网站了。

如果检查失败，后面的重载不会执行。按提示的文件名和行号修改，重新检查即可。再次编辑用 `sudo nano "$site"`，不要重新备份。

如果重载后网站打不开，立即按[回退步骤](#rollback)恢复。

### A6. 接入第二个域名 {#nginx-multi-site}

**服务器上只有一个网站的话，跳过这一小节。**

多个 Nginx 站点可以把请求交给同一个 SilkGate 服务。用宝塔或 1Panel 配好的反代站点也可以这样接。

下面假设 `example.com` 的后端在 `3000` 端口，已经填进 `[server].target`。第二个站点是 `chat.example.com`，后端在 `8000` 端口。

1. 打开 `/etc/silkgate/silkgate.toml`，按下面的例子添加第二个域名（登录控制台后，也可以直接在「**防护策略 → 路由规则 → 新增站点**」里填写并保存，无需在命令行执行第 2 步的 `reload`）。没有匹配到 `[[sites]]` 的域名，仍转给 `[server].target`。

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

2. 在服务器上逐条执行以下命令。配置检查通过后，重载 SilkGate 并测试第二个域名。确认第二个后端响应正常后，再修改 Nginx。

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl reload silkgate
curl -i -H 'Host: chat.example.com' http://127.0.0.1:8080/
```

3. 备份第二个站点的 Nginx 配置。按 [A4 步骤](#whole-site)配置 `location /`，将请求转发到 `http://127.0.0.1:8080`，并设置相同的请求头。执行 `sudo nginx -t && sudo systemctl reload nginx`，再用浏览器打开第二个网站。

要为某个域名单独限流或放行路径，在控制台的「**限定域名（选填）**」中输入该域名。直接修改配置文件时，在对应的 `[[routes]]` 里加上 `host = "chat.example.com"`。

如果某个网站由 Nginx 直接提供静态文件，请看 [ForwardAuth 接入步骤](/zh/docs/modes#forwardauth)。

**路线 A 到这里就装好了。** [登录 Web 控制台，验证网站流量](#login)。

## 路线 B · 让 SilkGate 直接提供 HTTPS {#https}

适合没有装 Nginx、后端已经在运行、`443` 端口空闲的服务器。SilkGate 内置了 **Let's Encrypt** 自动签发与续期功能（不用装 Certbot，也不用写续期脚本），同样支持使用你现有的 PEM 证书文件。还有其他域名时，按 [B5 步骤](#https-multi-site)添加即可。

### B1. 确认域名、端口和后端

先把域名的 A 记录指向服务器的公网 IPv4 地址。在云服务器安全组和服务器防火墙里放行入站 TCP `443`（想顺带把 `http://` 自动跳转到 `https://` 的话，把 TCP `80` 也一并放行）。

如果服务器启用了 UFW，可以这样放行：

```bash
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp
```

在**服务器上**执行：

```bash
sudo ss -ltnp
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

检查两件事：

- 没有其他程序监听 `443`。如果已经有 Nginx 在使用它，走路线 A。
- `3000` 换成自己的后端端口后，能看到网站平时的响应。没有首页就测试一个已有接口。

然后安装 SilkGate。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

### B2. 选择自动签发证书或使用已有证书

- **方式一（自动申请 Let's Encrypt 证书，免装 Certbot）**：直接进入 **B3** 开启内置 Let's Encrypt。SilkGate 会自动申请证书并续期，无需安装 Certbot。只要公网 `443` 的验证连接能直接到达 SilkGate（前面没有另一层 CDN 或代理先解开 HTTPS），只开放 `443` 端口也可通过 `TLS-ALPN-01` 申请；同时开放 `80` 端口时还会把 `http://` 自动跳转到 `https://`。
- **方式二（使用自己现有的 PEM 证书，或泛域名 `*.example.com` 证书）**：把证书链和私钥复制到 `/etc/silkgate/`，让低权限的 `silkgate` 服务账号能读取：

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /你的证书路径/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /你的私钥路径/privkey.pem /etc/silkgate/privkey.pem
```

### B3. 填写后端地址与 HTTPS 配置

```bash
sudo nano /etc/silkgate/silkgate.toml
```

找到原有的 `[server]` 和 `[tls]`，在原处修改（不要重复添加这两个配置段）。

**如果用方式一（自动申请 Let's Encrypt 证书）**，把 `example.com` 换成你的实际域名（多个域名可写成 `["example.com", "www.example.com"]`）：

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

`[tls]` 下的 `acme_email = "ops@example.com"` 可留空；填写后会作为 ACME 账户联系信息提交，但 Let's Encrypt 已不再发送证书到期提醒邮件，请在控制台查看证书状态和剩余天数。

**如果用方式二（使用已有 PEM 证书文件）**，填写 B2 复制好的证书和私钥路径：

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

`target` 填 B1 试通的后端地址。保留 `[security]` 里的 `protection_mode = "observe"`。

按 **Ctrl+O**、**回车**、**Ctrl+X** 保存退出。

### B4. 启动并测试 HTTPS

先检查配置。

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

看到 `configuration OK` 和 `mode=observe` 再继续。`geoip=not-installed` 不影响启动。

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

保存日志里的 **`Secret Path`、`Username` 和 `Password`**。初始密码只在创建时打印一次。

开启 `acme_enabled = true` 时，首次申请需要等待 Let's Encrypt 完成验证。先用 `sudo journalctl -u silkgate -f` 查看进度，确认域名解析指向这台服务器（若配了 `AAAA` 记录也要确认 IPv6 可达）且公网 `443` 能直达 SilkGate。能打开控制台后，可在「**防护策略 → 高级设置 → 直连 HTTPS 与自动证书**」查看剩余有效期和最近报错，排除问题后点「**立即重试**」（[常见排查](/zh/docs/faq#acme)）。签发完成后在服务器上测试 HTTPS：

```bash
curl -i --resolve example.com:443:127.0.0.1 https://example.com/
```

能看到 B1 中后端的正常响应，说明 SilkGate 已经能通过 HTTPS 提供网站内容了。

::: tip 自动续期与手动证书的区别
开启 `acme_enabled = true` 后，证书保存在 `/var/lib/silkgate/data/acme/`，到期前会自动续期并加载，无需重启服务。

只有使用方式二（手动复制 `cert_file` / `key_file`）时，才需要在外部证书续期后重新执行 B2 的两条 `sudo install` 复制命令并运行 `sudo systemctl reload silkgate`。
:::

### B5. 添加第二个 HTTPS 域名 {#https-multi-site}

**只托管一个域名的话，跳过这一小节。**

建立 HTTPS 连接时，SilkGate 根据 SNI 选择证书；收到 HTTP 请求后，再根据请求的域名匹配 `[[sites]]` 选择后端。先把新域名的 DNS A 记录指向这台服务器。这里以新增 `chat.example.com`（后端在 `8000` 端口）为例：

- **已开启 `acme_enabled = true` 时**：不用改 `acme_domains`，也不用手动申请证书。直接在控制台「**防护策略 → 路由规则 → 新增站点**」添加，或在 `/etc/silkgate/silkgate.toml` 里加一段 `[[sites]]`：

```toml
[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

在控制台点击保存（或在服务器执行 `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate`）后，SilkGate 会自动在后台为 `chat.example.com` 申请并续期证书。（只有 `*.example.com` 这样的泛域名仍需手动填 `cert_file` 与 `key_file`。）

- **使用手动证书文件时**：按 B2 的 `sudo install` 命令把新域名的证书（`0644`）和私钥（`0600`）复制到 `/etc/silkgate/`，在该 `[[sites]]` 下填上 `cert_file` 与 `key_file`，再执行 `sudo systemctl reload silkgate`。

签发或重载完成后，在本机测试新域名：

```bash
curl -i --resolve chat.example.com:443:127.0.0.1 https://chat.example.com/
```

**路线 B 到这里就装好了。** [登录 Web 控制台，验证网站流量](#login)。

## 路线 C · 用 Docker 或 Docker Compose 部署 {#docker}

下面两种装法选一种就行。

| 你现在怎么运行网站 | 选哪一种 |
| --- | --- |
| Compose 里已经有一个使用官方 Nginx 镜像的服务 | C1，替换这个服务的镜像 |
| 想单独运行 SilkGate，后端在 Linux 宿主机上 | C2，启动一个独立容器 |

下面的 Docker 命令都在**服务器上**执行。假设 Docker 已经安装好，当前账号可以运行 `docker`。

### C1. 替换 Compose 里的 Nginx 镜像

进入原来的 Compose 项目目录，查看服务名。

```bash
docker compose config --services
```

下面假设配置文件叫 `compose.yaml`，Nginx 服务叫 `web`。如果你的文件叫 `docker-compose.yml`，服务叫 `nginx`，就换成实际名称。

先备份，再打开文件。

```bash
cp -p compose.yaml "$HOME/compose-before-silkgate.yaml"
nano compose.yaml
```

找到 Nginx 服务，把原来的 `image: nginx:...` 改成：

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

在这个服务已有的 `volumes:` 下面加一行，和其他挂载项对齐。

```yaml
- ./silkgate-state:/var/lib/silkgate
```

如果原来没有 `volumes:`，就在 `image:` 同一层加上：

```yaml
volumes:
  - ./silkgate-state:/var/lib/silkgate
```

保留原有的端口、证书和 Nginx 配置挂载。`silkgate-state` 目录用来保存规则、密钥和登录信息，重建容器后还能继续用。

保存退出后，检查 Compose 文件，只更新这个服务。

```bash
docker compose config -q && docker compose up -d --no-deps web
docker compose ps
docker compose logs web
```

重建 Nginx 容器时，网站可能会短暂断开。等服务启动后，打开原来的网站确认能正常访问。

保存日志里的 **`Secret Path`、`Username` 和 `Password`**。一体化镜像已经处理了控制台路径，不需要另外添加 Nginx 转发规则。

**用 C1 的话，到这里就装好了。** [登录 Web 控制台，验证网站流量](#login)。

### C2. 单独运行 SilkGate 容器

下面适用于 Linux 宿主机上的后端。使用 [host 网络](https://docs.docker.com/engine/network/drivers/host/)，容器就能通过 `127.0.0.1` 访问宿主机上的服务。

先在服务器上确认后端能正常响应。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:3000/
```

把 `3000` 换成实际后端端口。如果后端已经占用了 `8080`，下面的 `SILKGATE_BIND` 改为 `127.0.0.1:18080`。

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest
```

两个卷分别保存配置文件，以及密钥和登录信息。后端也在容器里时，请按[容器之间怎么连接](/zh/docs/modes#containers)设置网络和后端地址。

查看首次启动日志，保存 **`Secret Path`、`Username` 和 `Password`**。

```bash
docker logs silkgate
```

测试容器能否正常转发请求。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

应该能看到刚才直接访问后端时的正常响应。遇到 `502`，先检查 `SILKGATE_TARGET`。

**还没准备域名或 Nginx？** 可以先用下面登录章节里的 SSH 隧道，在自己电脑上试用网站和控制台。此时公网流量还没有经过 SilkGate。

**宿主机上已经有 Nginx？** 继续在服务器上执行：

```bash
sudo nginx -T 2>&1 | less
```

输入 `/example.com` 搜索自己的域名，找到监听 `443` 的站点。输入 `?^# configuration file` 向上查找站点文件路径，按 `q` 退出。

把下面第一行换成实际路径，备份后编辑。

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

把以下设置合并到已有的 `location /`，保留其他业务设置。如果容器使用 `18080`，记得修改 `proxy_pass`。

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

::: tip 只有用到 WebSocket 的网站才需要这一步
如果还没有定义 `$connection_upgrade`，在由 `http` 直接引入的站点文件顶部、`server` 外面加上这 4 行：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';
}
```

把 `location /` 中的 `proxy_set_header Connection "";` 替换为：

```nginx
proxy_set_header Upgrade    $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```
:::

保存退出，检查并重载 Nginx。

```bash
sudo nginx -t && sudo systemctl reload nginx
```

检查通过后，打开原来的网站确认能正常访问。

## 登录 Web 控制台，验证流量已经接入 {#login}

### 找到自己的后台地址和密码 {#credentials}

首次启动时，日志里会出现这样一段。下面的路径和密码只是示例。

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

记住这三行：

| 日志里的字段 | 你要保存的内容 |
| --- | --- |
| `Secret Path` | 随机生成的后台路径，包括开头和结尾的 `/` |
| `Username` | 登录账号，示例里是 `sgadmin` |
| `Password` | 初始密码，只在首次创建时打印一次 |

不要把这段日志截图发到群里。找不到密码时可以[重置管理员密码](/zh/docs/faq#password)。

### 已经有 HTTPS 域名

回到**自己电脑上**，打开浏览器，把日志里的 `Secret Path` 接在网站域名后面。

例如，网站是 `https://example.com`，日志里的路径是 `/k9m2p4x8q1w5n3r64t/`，那么控制台地址就是：

```text
https://example.com/k9m2p4x8q1w5n3r64t/
```

换成自己的域名和随机路径，末尾的 `/` 别漏。输入日志里的用户名和密码登录。

同一个 SilkGate 服务下的所有域名共用一个控制台，无需另开端口。只要该域名的后台请求会转发给 SilkGate，就可以在域名后加上 `Secret Path` 打开控制台。

### 还没有域名，想先在电脑上试试

**不要直接把日志里的 `http://127.0.0.1:8080/...` 粘到自己电脑的浏览器里。**

`127.0.0.1` 永远表示当前这台机器。服务器上的 `127.0.0.1` 指服务器，电脑浏览器里的 `127.0.0.1` 指你自己的电脑。

如果你用的是路线 A 或 C2 的本机 HTTP 监听方式，可以通过 SSH 把这两个地址连起来。

在**自己电脑上另开一个终端**，把账号和 IP 换成平时登录服务器用的值。

```bash
ssh -N -L 8080:127.0.0.1:8080 user@SERVER_IP
```

登录后窗口可能没有任何输出，这是正常的。保持这个窗口开着。

现在可以在自己电脑的浏览器里访问：

- 网站：`http://127.0.0.1:8080/`
- 控制台：`http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/`，换成自己的路径。

命令里第一个 `8080` 是电脑端口，最后一个 `8080` 是服务器端口。服务器上的 SilkGate 如果用的是 `18080`，就执行：

```bash
ssh -N -L 8080:127.0.0.1:18080 user@SERVER_IP
```

用完按 **Ctrl+C** 关闭隧道。

### 怎么确认部署成功了？

1. 在控制台打开**流量总览**，记一下**近 60 秒请求**的数字。
2. 另开一个浏览器标签页，访问自己的网站，打开几篇文章，或者调用一个平时能正常返回的接口。
3. 确认页面内容、登录和接口响应正常。做 AI 聊天网站的话，再发一条消息，看看回复能不能逐字显示。
4. 回到控制台刷新，看看**近 60 秒请求**有没有上涨。

**网站能正常使用，刚才的访问也能在控制台里看到，就说明这条访问路径已经经过 SilkGate。**

统计卡片下方的**分时流量趋势**可查看全站或某个域名过去 `1 小时`、`6 小时`、`24 小时`、`7 天` 的流量，重启后也不会清空；点击柱状图即可查询该时段已保存的请求日志。日志文件默认关闭，需要保留超过最近 200 条的历史记录并导出 CSV / JSONL 时，到「**防护策略 → 高级设置 → 请求审计与安全事件日志（JSONL）**」开启本地轮转文件（保存到硬盘的日志在控制台中叫「**落盘请求审计**」）。

如果数字没动，换一个没有被浏览器或 CDN 缓存的页面再试。还没变化，就检查这个页面实际命中了哪一段 Nginx `location`。

如果只通过 SSH 隧道测试，说明本机转发已经正常。要确认公网也接入了，还要用原来的 HTTPS 域名再测一次。

::: warning 先别急着开启正式防护
观察模式下先让网站跑一段时间，看看哪些请求会触发验证。

手机 App、小程序、支付回调、合作方脚本和定时任务通常无法完成浏览器验证。在**实时日志 → 仅观察**中找到确认过的请求，展开后点击**放行路径**。

手动写规则时，把对应的 `level = "exempt"` 规则放在 `/api/*` 和 `/*` 等范围更大的规则前面。后端仍然要检查登录凭证和支付签名。

按[控制台入门指南](/zh/docs/onboarding)测试完，再切换到**正式防护**（`enforce`）。如果网页和 App 共用同一个接口，先看[共用接口怎么处理](/zh/docs/configuration#shared-api)。
:::

## 平滑升级到新版本（不丢配置、密码和访客会话） {#upgrade}

升级不会覆盖或重置你本地的五类文件：

- `silkgate.toml`（站点、路由、爬虫策略及你手写的注释）
- `admin.cred`（随机后台入口 `Secret Path` 与管理员密码哈希）
- `master.key`（保留后，尚未过期的访客通行 Cookie 可以继续使用）
- `telemetry.json` 与 `events.jsonl`（`24 小时` / `7 天` 流量趋势图和历史审计日志）
- `silkgate-*.mmdb` 与 `acme/`（离线 IP 归属库和自动签发的 HTTPS 证书）

### Linux 脚本安装（`install.sh`）

直接在**服务器上**重新执行原来的安装命令：

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
```

检测到已安装时，脚本不会覆盖 `/etc/silkgate/silkgate.toml`，而是先把旧程序备份到 `/usr/local/bin/silkgate.prev`，并用新版程序检查现有配置。检查未通过会自动恢复旧程序、不重启运行中的服务；检查通过后，只重启原本正在运行的 `silkgate` 服务（现有连接可能需要重连）。

如果想一键退回升级前的旧版本：

```bash
sudo install -m 0755 /usr/local/bin/silkgate.prev /usr/local/bin/silkgate && sudo systemctl restart silkgate
```

### Docker Compose 一体化镜像（C1）

在原有的 Compose 目录执行（保持 `./silkgate-state:/var/lib/silkgate` 挂载不变）：

```bash
docker compose pull web && docker compose up -d --no-deps web
```

### 独立 Docker 容器（C2）

拉取最新镜像后，保留原来的 `-v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data` 两个数据卷重建容器：

```bash
docker pull ghcr.io/basicblockai/silkgate:latest
docker stop silkgate && docker rm silkgate
# 重新运行你在 C2 中使用的 docker run 命令（保留两个 -v 数据卷）
```

## 10 秒切回原状与卸载 {#rollback}

网站切换后出现异常，先恢复原来的访问方式。等网站恢复正常，再决定是否卸载。

### 路线 A 或 C2 · 恢复原来的 Nginx 配置

在刚才的**服务器终端**里执行：

```bash
sudo cp "$HOME/site-before-silkgate.conf" "$site" &&
sudo nginx -t &&
sudo systemctl reload nginx
```

如果已经重新登录过服务器，先重新设置站点文件路径。

```bash
site=/etc/nginx/sites-enabled/example.com
```

然后再执行上面的恢复命令。如果额外修改过其他配置文件，也一并恢复对应的备份。

打开原来的网站确认能正常访问。现在 Nginx 已经直接把请求发给原来的后端，可以安全地停掉 SilkGate。

### 路线 B · 停止直接提供 HTTPS

```bash
sudo systemctl disable --now silkgate
```

这会释放 `443` 端口，也会关闭 SilkGate 提供的 HTTPS 入口。原来的后端仍然在自己的端口运行。如果需要继续通过 HTTPS 访问网站，先准备好接替它的服务。

### 路线 C1 · 恢复原来的 Compose 镜像

在原来的 Compose 项目目录执行。文件名和服务名换成自己的。

```bash
cp "$HOME/compose-before-silkgate.yaml" compose.yaml &&
docker compose config -q &&
docker compose up -d --no-deps web
```

这会按备份重新创建原来的 Nginx 服务。`silkgate-state` 目录里的数据会保留。

### 卸载通过安装脚本或压缩包安装的 SilkGate

确认网站已经不依赖 SilkGate 后，在**服务器上**执行：

```bash
sudo systemctl disable --now silkgate
sudo rm -f /etc/systemd/system/silkgate.service
sudo rm -f /usr/local/bin/silkgate
sudo systemctl daemon-reload
```

以上命令保留 `/etc/silkgate`、`/var/lib/silkgate` 和服务账号，方便以后恢复。配置目录里可能有证书和私钥，请妥善保管。

### 卸载独立 Docker 容器

```bash
docker stop silkgate
docker rm silkgate
```

这会移除容器，保留 `silkgate-config` 和 `silkgate-data` 两个数据卷。

## 手动下载压缩包安装 {#manual}

如果不想使用安装脚本，可以用下面的命令代替路线 A 或 B 中的 `curl ... | sudo sh`。适用于首次安装的 Ubuntu 或 Debian 服务器。

先在**服务器上**查看处理器类型。

```bash
uname -m
```

| 输出 | 下载文件 |
| --- | --- |
| `x86_64`，Intel 或 AMD | [silkgate-linux-x86_64.tar.gz](https://silkgate.io/downloads/silkgate-linux-x86_64.tar.gz) |
| `aarch64`，ARM | [silkgate-linux-arm64.tar.gz](https://silkgate.io/downloads/silkgate-linux-arm64.tar.gz) |
| SHA-256 校验清单 | [SHA256SUMS](https://silkgate.io/downloads/SHA256SUMS) |

下面几段命令要在同一个终端里执行。ARM 服务器把第一段里的 `x86_64` 改成 `arm64`。

```bash
mkdir -p ~/silkgate-install && cd ~/silkgate-install
pkg=silkgate-linux-x86_64.tar.gz
curl -fLO "https://silkgate.io/downloads/$pkg"
curl -fLO https://silkgate.io/downloads/SHA256SUMS
grep -F "$pkg" SHA256SUMS | sha256sum -c -
```

**看到压缩包文件名后面显示 `OK` 再继续。** 校验失败就重新下载，不要解压安装。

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

看到版本号后，程序、服务账号和配置文件就准备好了。接下来按你选择的路线填写后端地址和证书，再检查配置、启动服务。无需再运行安装脚本。

## 命令行速查表

以下命令在服务器上执行。

通过安装脚本或上面的压缩包安装时，表中带 `*` 的命令需要使用 `silkgate` 账号，并指定配置文件。例如，查看后台地址的完整命令是：

```bash
sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml
```

| 命令 | 用途 |
| --- | --- |
| `silkgate check` * | 检查配置和证书权限。 |
| `silkgate serve` * | 在前台运行网关和控制台。使用 systemd 时不用手动执行。 |
| `silkgate healthcheck` * | 检查本机服务，退出码 `0` 表示正常。 |
| `silkgate admin info` * | 查看后台地址和凭据文件位置。 |
| `silkgate admin reset-password` * | 重置密码，新密码只显示一次。加 `--rotate-path` 可以同时更换后台路径。 |
| `silkgate admin rotate-path` * | 只更换后台路径。单独配置过 Nginx 后台路径时，也要同步修改。 |
| `silkgate geoip update` * | 下载并校验 IP 归属库。可用 `--base-url` 指定下载源。 |
| `silkgate bots sync` * | 立即更新已配置的爬虫地址列表。 |
| `silkgate top` * | 实时查看流量。加 `--once` 只看一次，远程连接用 `--admin` 和 `--token`。 |
| `silkgate init --nginx` | 打印代理配置。使用 Caddy 或 Traefik 时换成 `--caddy` 或 `--traefik`。 |
| `silkgate nginx weave` | 生成运行时使用的 Nginx 配置副本。 |
| `silkgate nginx supervise` | 同时运行 SilkGate 和 Nginx。 |
| `silkgate nginx healthcheck` | 检查一体化镜像里的两个服务。 |
| `silkgate version` | 查看版本。 |
| `silkgate help` | 查看用法。另有 `silkgate admin help` 和 `silkgate nginx help`。 |

### 常用服务管理命令

| 操作 | 命令 |
| --- | --- |
| 查看运行状态 | `sudo systemctl status silkgate` |
| 查看最近 50 行日志 | `sudo journalctl -u silkgate -n 50 --no-pager` |
| 持续查看日志，按 Ctrl+C 退出 | `sudo journalctl -u silkgate -f` |
| 修改规则或 `[[sites]]`、更换证书、重置密码后重载配置 | `sudo systemctl reload silkgate` |
| 修改 `bind` 或从 HTTP 改为 HTTPS 后重启 | `sudo systemctl restart silkgate` |
| 停止服务 | `sudo systemctl stop silkgate` |

## 环境变量速查表

在 systemd 服务或容器中设置。环境变量优先于配置文件里的对应值。不要把密码和密钥提交到代码仓库。

| 变量 | 用途 |
| --- | --- |
| `SILKGATE_BIND` | 监听地址，对应 `server.bind`。 |
| `SILKGATE_TARGET` | 后端地址，对应 `server.target`。 |
| `SILKGATE_WORKERS` | 工作线程数，取值 1–256，默认自动选择。 |
| `SILKGATE_MASTER_SECRET` | 使用共享的 32 字节主密钥，填写 64 位十六进制或 Base64url 编码。 |
| `SILKGATE_ADMIN_TOKEN` | 完整管理权限，对应 `admin.auth_token`。 |
| `SILKGATE_METRICS_TOKEN` | 只读监控权限，对应 `admin.metrics_token`。 |
| `SILKGATE_BYPASS_TOKEN` | 自有服务免验密钥，对应 `security.bypass_token`。 |
| `SILKGATE_EVENT_LOG` | 请求日志输出方式，对应 `logging.event_log`，可选 `off`、`file` 或 `stdout`。 |
| `SILKGATE_LOG_SCOPE` | 请求日志记录范围，对应 `logging.scope`，可选 `security`、`blocked` 或 `all`。 |
| `SILKGATE_LOG_DETAIL` | 请求日志详细程度，对应 `logging.detail`，可选 `minimal`、`standard` 或 `forensic`。 |
| `SILKGATE_AUTO_INJECT_SDK` | 自动向网页 `<head>` 注入 `sdk.js`（`true` 或 `false`），对应 `security.auto_inject_sdk`。 |
| `SILKGATE_TRUST_CLOUDFLARE_IPS` | 自动信任 Cloudflare 官方回源网段（`true` 或 `false`），对应 `server.trust_cloudflare_ips`。 |
| `SILKGATE_ALERTS_ENABLED` | 异常告警总开关（`true` 或 `false`），对应 `alerts.enabled`。 |
| `SILKGATE_ALERT_WEBHOOK_URL` | 群机器人或自建 Webhook 接收地址，对应 `alerts.webhook_url`。 |
| `SILKGATE_ALERT_SECRET` | 机器人加签密钥或 `HMAC-SHA256` 签名密钥，对应 `alerts.secret`。 |
| `SILKGATE_ALERT_SMTP_HOST` | SMTP 发信服务器域名或 IP，对应 `alerts.email.smtp_host`。 |
| `SILKGATE_ALERT_SMTP_USER` | SMTP 登录账号，对应 `alerts.email.username`。 |
| `SILKGATE_ALERT_SMTP_PASSWORD` | SMTP 密码或客户端授权码，对应 `alerts.email.password`。 |
| `SILKGATE_ALERT_EMAIL_TO` | 告警收件人邮箱（多个用英文逗号分隔），对应 `alerts.email.to`（与 `smtp_host` 同时设置时自动启用邮件通知）。 |

### 安装脚本使用的变量

| 变量 | 默认值和用途 |
| --- | --- |
| `SILKGATE_DOWNLOAD_BASE` | `https://silkgate.io/downloads`，压缩包和校验清单的下载地址。 |
| `SILKGATE_BIN_DIR` | `/usr/local/bin`，程序安装目录。 |

### 仅供 Nginx 一体化镜像使用

| 变量 | 默认值和用途 |
| --- | --- |
| `SILKGATE_INITIAL_MODE` | 首次生成配置时的防护模式，默认 `observe`，可选 `enforce`。 |
| `SILKGATE_STATE_DIR` | 持久化目录，默认 `/var/lib/silkgate`。 |
| `SILKGATE_CONFIG` | 配置文件，默认是持久化目录下的 `silkgate.toml`。 |
| `SILKGATE_RUNTIME_DIR` | 临时目录，默认 `/run/silkgate`。 |
| `SILKGATE_NGINX_CONF` | 原始 Nginx 配置，默认 `/etc/nginx/nginx.conf`。 |
| `SILKGATE_NGINX_OUT_DIR` | 生成的配置副本目录，默认是临时目录下的 `nginx`。 |
| `SILKGATE_NGINX_BIN` | Nginx 可执行文件的实际路径。 |
| `SILKGATE_AUTO_INJECT` | 默认自动在配置副本中加入验证，设为 `off` 可关闭。 |
