# 在第一台 Linux 服务器上用 SilkGate

[English](../en/overview.md) | 简体中文

假设你在云服务器上跑了一个博客或 AI 聊天网站。你想让搜索引擎收录文章，让读者照常打开网页，也想少花点被脚本反复调用接口产生的费用。SilkGate 装在应用前面，判断哪些请求需要浏览器验证。登录、权限和支付验签仍由你的应用处理。

```text
安装前  浏览器 -> Nginx :443 -> 网站后端 :3000
安装后  浏览器 -> Nginx :443 -> SilkGate :8080 -> 网站后端 :3000
```

## 访客打开网页时会发生什么？

- **第一次访问**。开启正式防护后，浏览器通常在后台自动完成验证。需要确认时，可以用鼠标、触屏或键盘点一下。
- **再点一篇文章**。浏览器带上已通过验证的 Cookie。手机从 Wi-Fi 切到 5G，通常还能继续用。
- **搜索收录**。SilkGate 根据域名和可信 IP 核实爬虫身份。你可以允许搜索收录，同时拒绝识别出的训练爬虫。
- **付费接口**。按需限制每个浏览器会话的调用次数，共用校园网的室友各算各的。如果还需要每次调用都验签，给网页加一行脚本即可。

网关和 Web 控制台在同一个程序里，不需要另装数据库。验证通过后，网页、脚本和 JSON 保持后端原样。聊天回复可以边生成边显示，WebSocket 也能保持连接。原来用来加速静态文件的 CDN 和云厂商提供的带宽防护仍然可以保留。

## 5 分钟上手

下面假设你用的是带 systemd 的 Ubuntu 或 Debian，后端已经在运行。Docker 用户直接看[容器部署](configuration.md#docker)。[完整安装步骤](https://silkgate.io/zh/docs/)还包括手动下载和证书配置。

### 1. 确认自己的后端端口

在自己电脑的终端里，用云厂商给你的账号和公网 IP 登录。之后的命令在服务器上执行。

```bash
ssh user@SERVER_IP
```

从应用日志或 Nginx 的 `proxy_pass` 找到实际端口，替换下面的 `3000`。FastAPI 常用 `8000`，Flask 常用 `5000`。后端没有首页时，换成一个能正常访问的接口。

```bash
sudo ss -ltnp
curl -i http://127.0.0.1:3000/
```

### 2. 安装，改一行配置

缺少工具时先执行 `sudo apt update && sudo apt install -y curl nano`。[安装脚本](../../../website/public/install.sh)会校验安装包，创建服务账号、配置文件和系统服务。已有配置会保留。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
```

找到 `[server]`，把 `target` 改成第 1 步试通的后端地址。`bind` 是 SilkGate 接收请求的地址。保留文件的其他内容，包括 `protection_mode = "observe"`。

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"
```

如果后端已经占了 `8080`，把 `target` 写成 `http://127.0.0.1:8080`，把 `bind` 改成 `127.0.0.1:18080`。后面测试和 Nginx 转发也要用 `18080`。按 **Ctrl+O**、**回车**保存，再按 **Ctrl+X** 退出。

### 3. 启动，在服务器上先试一次

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
```

看到 `configuration OK` 和 `mode=observe` 再继续。观察模式只记录哪些请求会触发规则，网站请求照常放行，不弹验证也不按规则拦截。

```bash
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

保存好日志中的 **Secret Path**、用户名 `sgadmin` 和初始密码。密码只在创建时打印一次。把下面的域名改成你自己的，确认能看到第 1 步里的页面。

```bash
curl -i -H 'Host: example.com' http://127.0.0.1:8080/
```

### 4. 接上 Nginx，登录控制台

按 [Nginx 示例](configuration.md#nginx)改站点配置，先检查再重载。没有 Nginx 也可以[直接提供 HTTPS](configuration.md#https)。浏览器打开 `https://你的域名/k9m2p4x8q1w5n3r64t/`，换成自己的域名和 **Secret Path**，保留末尾的斜杠。

日志里的 `127.0.0.1` 指的是服务器。没有域名时，想先试试本机 HTTP，就在**自己电脑上**另开终端，执行下面的命令并保持连接。

```bash
ssh -L 8080:127.0.0.1:8080 user@SERVER_IP
```

这时电脑上才能用 `http://127.0.0.1:8080/` 访问网站，接上自己的随机路径就能打开控制台。不要把这个端口开放到公网。

### 5. 确认接入成功

打开两个页面，再刷新控制台的**流量总览**。**近 60 秒请求**应该会上涨。以后改规则、下载 IP 归属库和看日志都能在控制台完成。

**切换正式防护前**，先测试 App、回调和定时任务，对照[放行清单和路由模板](configuration.md)补齐规则。想了解内部实现，可以阅读[架构说明](../../architecture.md)。
