# 聊天、搜索和短信接口怎么防刷

用户打开一次网页，可能接着搜一百次，也可能点一次就让你付一条短信的钱。挑最费资源或最花钱的接口开始。下面两项可以单独用。

| 遇到的情况 | 可以怎么做 |
| --- | --- |
| 有脚本不停调用 `/api/chat`、`/api/search` 或 `/api/sms`。 | 用 `session_rpm` 限制每个已验证的浏览器会话每分钟能调几次。只开这项不用改网页。 |
| 有人把浏览器 Cookie 复制到 Python 或 `curl` 里用，或把同一个请求反复发送。 | 用 `require_dynamic_sig = true` 要求每次请求都带新签名。先按下文加好脚本。 |

## 1. 给正常使用留点余量

先看一个人正常使用时最忙的一分钟会调几次，把重试也算进去，再留点余量。把这条规则放在 `/api/*` 和 `/*` **之前**。发起一次对话算一次，回答分段传回不会重复计数。

```toml
[[routes]]
pattern = "/api/chat"
level = "silent"
session_rpm = 30
```

**全宿舍共用一个 IP 呢？** 你和室友各有自己的通行凭证，这条规则下各自每分钟能发 30 次。你在同一分钟内发第 31 次，只有你会收到 `429`。等响应头 `Retry-After` 指定的秒数后再试。同一个浏览器里共用凭证的标签页会一起计数。

短信接口还要在后端按手机号、账号限制次数。一个人可能在多个浏览器里登录同一账号。

## 2. 自动注入或手动加一行 `sdk.js`

SDK 给浏览器的 `fetch` 和 `XMLHttpRequest` 请求添加一次性签名 `X-Silkgate-Sig`，范围限于当前网站及下文你允许的其他域名；请求对象存储（OSS / S3）、统计或支付等其他第三方域名时不会添加 SilkGate 签名。Next.js 服务端请求、普通表单提交和原生 `EventSource` 连接也不走 `sdk.js`。

开启 `require_dynamic_sig = true` 前，任选下面一种方式加载脚本：

- **自动写入 `<head>`（`auto_inject_sdk = true`）**：默认关闭，只用于需要接口签名的站点。可在控制台「**防护策略 → 路由规则**」开启「**自动向网页 `<head>` 注入 `sdk.js`**」（或在 `[security]` 下设 `auto_inject_sdk = true`）。页面的 `Content-Security-Policy` 含脚本 `nonce` 时会自动沿用；策略不允许加载 SDK 或页面已有 `sdk.js` 时会跳过。原生反向代理只对符合条件的未压缩 `200 OK` HTML 页面生效，并把 SDK 放在业务 `<script>` 和 `<base>` 之前；`silkgate-nginx` 一体化镜像则在 `</head>` 前插入完整 SDK 地址（若页面脚本更早发起请求，请手动提前加载 SDK）。
- **手动加一行 `<script>`（兼容所有接入方式，包括外部 Caddy / Traefik 旁路 `ForwardAuth`）**：按下文在前端模板的 `<head>` 里加一行 `<script src="/__silkgate/sdk.js"></script>`。

### 前后端分在不同子域名（如 `www.example.com` 调 `api.example.com`） {#cross-subdomain}

如果前端在 `https://www.example.com`，接口在独立的 `https://api.example.com`，不用改 Nginx 把接口反代回 `www` 域名下：

1. **配置可信的共享域名**：确认 `example.com` 下各子域名上的服务都可信、且需要共用通行 Cookie 时，在 `[security]` 里设 `cookie_domain = "example.com"`（也可在控制台「**防护策略 → 路由规则**」点「**一键允许跨子域：example.com**」）。只需要跨子域接口签名、不想共享通行 Cookie 时，改填 `api_sig_domains = ["example.com"]`。只加入你信任的域名。
2. **跨域预检（CORS）**：保留后端接口原有的跨域来源权限。使用 SilkGate 反向代理或 `silkgate-nginx` 一体化镜像时，网关会自动处理签名请求头对应的 `OPTIONS` 预检；使用外部 Caddy 或 Traefik 旁路 `ForwardAuth` 时，请在代理或后端的 `Access-Control-Allow-Headers` 中加上 `X-Silkgate-Sig`，并在 `Access-Control-Expose-Headers` 中加上 `X-Silkgate-Sig-Error, Retry-After`。
3. **Cookie 登录与 Bearer JWT 的各自条件**：
   - 应用靠 Cookie 登录时，`fetch` 需设置 `credentials: "include"`（XHR 设 `withCredentials = true`），API 需返回具体的前端 `Origin` 和 `Access-Control-Allow-Credentials: true`。
   - 应用靠 `Authorization: Bearer` 传 JWT 时，照常发送 `Authorization`（不带跨域 Cookie 的 `credentials: "same-origin"` 即可工作），并在 API 的 CORS 配置中允许 `Authorization`。SilkGate 签名不能替代应用的登录鉴权。

前端入口页本身仍应经过 SilkGate（保持 `silent` 无感验证），让首次访问的浏览器先拿到通行凭证。

#### 纯静态前端从 API 域名加载 `sdk.js`

如果你的可信子域名托管纯静态页面、本地未转发 `/__silkgate/`，在浏览器已持有可用于 SDK 初始化的通行凭证后，可从 API 域名加载脚本：`<script src="https://api.example.com/__silkgate/sdk.js" data-domains="example.com"></script>`。`data-domains` 用逗号列出需要签名的目标域名，服务器配置中也必须通过 `cookie_domain` 或 `api_sig_domains` 授权这些域名；第三方托管平台域名与自有子域名的 Cookie 条件不同。

同一台 SilkGate 上托管的其他无关域名（如 `other-site.org`）不会出现在 `sdk.js` 里，也无法混用 `example.com` 的签名。同一个 SilkGate 实例上命中同一条规则时共用 `session_rpm` 额度，不同规则分别计数。

### 普通 HTML、Vite 的 Vue 或 React 项目

打开页面模板，Vite 项目就打开根目录的 `index.html`。把 SDK 放进 `<head>`，排在**业务脚本之前**，只加一次。保留项目原来的入口文件名，比如 `/src/main.tsx`、`/src/main.js` 或 `/src/main.ts`。

```html
<head>
  <meta charset="utf-8">
  <script src="/__silkgate/sdk.js"></script>
</head>
<body>
  <div id="app"></div>
  <script type="module" src="/src/main.ts"></script>
</body>
```

### Next.js 的 App Router

在 `app/layout.tsx`（或 `src/app/layout.tsx`）里，给原来的根布局加上导入语句和 `Script` 标签。[Next.js 会把 `beforeInteractive` 脚本放进页面的 head](https://nextjs.org/docs/app/api-reference/components/script#beforeinteractive)。

```tsx
import Script from "next/script"

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html>
      <head>
        <Script src="/__silkgate/sdk.js" strategy="beforeInteractive" />
      </head>
      <body>{children}</body>
    </html>
  )
}
```

重新构建并发布前端。入口页保留 `silent`，让浏览器有机会拿到通行凭证。通过 SilkGate 打开页面，在浏览器开发者工具的**网络**面板里确认 `/__silkgate/sdk.js` 返回了 JavaScript。

## 3. 开启验签，实测一次请求

只保护聊天时，在第一个例子里加 `require_dynamic_sig = true` 即可。如果除了回调以外，`/api/*` 都由已加脚本的网页调用，也可以换成下面的整组规则。手机 App、合作方接口也要先放行。[多端共用同一地址时先拆分](/zh/docs/configuration#shared-api)。

```toml
[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/api/*"
level = "silent"
session_rpm = 60
require_dynamic_sig = true

[[routes]]
pattern = "/*"
level = "silent"
```

一条通配规则下的多个路径共用额度。搜索和聊天想分开计数，就各写一条规则。

1. 在测试站开启正式防护，或完成[上线检查](/zh/docs/onboarding)后再开启。重新打开受保护的页面拿到凭证。新访客在观察模式下不会自动拿到凭证。
2. 发一条消息。在**网络**面板里点开接口请求，检查请求头中有没有 `X-Silkgate-Sig`。SilkGate 转发时会移除它，所以后端看不到。
3. 如果遇到 `403`，检查页面凭证、`/__silkgate/sdk-init` 和请求域名。正常业务受影响就先切回观察模式。后端照常处理登录和支付验证。

[一次性签名怎么处理同时发出的多个请求](/zh/docs/security-model#signatures)
