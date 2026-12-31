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

SDK 会给浏览器的同源请求以及下面授权过的兄弟子域名 `fetch` / `XMLHttpRequest` 请求自动加上一次性签名 `X-Silkgate-Sig`。请求对象存储（OSS / S3）、统计或支付等第三方域名时不会加任何请求头，也不会影响第三方接口的 CORS 预检。Next.js 服务端请求、普通表单提交和原生 `EventSource` 连接也不走 `sdk.js`。

开启 `require_dynamic_sig = true` 前，任选下面一种方式加载脚本：

- **不改前端代码（反向代理模式）**：在控制台打开「**防护策略 → 路由规则**」，开启「**自动向网页 `<head>` 注入 `sdk.js`**」（或在 `[security]` 下设 `auto_inject_sdk = true`）。SilkGate 只会在返回 `200 OK` 的网页 `<head>` 中插入一次 `<script src="/__silkgate/sdk.js"></script>`；如果页面本身已经加过 `sdk.js` 会自动跳过，页面带 `Content-Security-Policy` 脚本 `nonce` 时也会自动沿用。
- **手动加一行 `<script>`（兼容所有接入方式，包括旁路 `ForwardAuth` 和静态托管）**：按下文在前端模板的 `<head>` 里加一行 `<script src="/__silkgate/sdk.js"></script>`。

### 前后端分在不同子域名（如 `www.example.com` 调 `api.example.com`） {#cross-subdomain}

如果前端在 `https://www.example.com`，接口在独立的 `https://api.example.com`，**不需要**去改 Nginx 把接口反代回 `www` 域名下，也不用改后端的 CORS 允许头列表：

1. 确认 `example.com` 下的子域名都归你管理后，在 `[security]` 里设 `cookie_domain = "example.com"`（也可直接在控制台「**防护策略 → 路由规则**」点「**一键允许跨子域：example.com**」）。如果你只想允许子域名之间共用接口签名、不想共享网页通行 Cookie，可以改填 `api_sig_domains = ["example.com"]`。
2. 后端接口照常按你原本的跨域配置允许 `https://www.example.com`（返回 `Access-Control-Allow-Origin: https://www.example.com`）即可。在反向代理模式下，面对已授权兄弟子域名的 `OPTIONS` 预检，SilkGate 会在回源前自动剥离 `x-silkgate-sig`，并在后端放行该来源时自动补齐签名允许头，FastAPI、Spring、Go `rs/cors` 等框架不用改代码。（如果使用旁路 `ForwardAuth`，请求由 Nginx、Caddy 或 Traefik 直接转发给后端，请在代理或后端的 `Access-Control-Allow-Headers` 中加上 `X-Silkgate-Sig`，并在 `Access-Control-Expose-Headers` 中加上 `X-Silkgate-Sig-Error, Retry-After`。）
3. 无论前端发请求时带 Cookie（`credentials: "include"`），还是用 `Authorization: Bearer` 传 JWT、不带跨域 Cookie（`fetch` 默认的 `credentials: "same-origin"`），跨子域验签都能直接生效。前端入口页本身仍应经过 SilkGate（保持 `silent` 无感验证），让首次访问的浏览器先拿到通行凭证；若 `www.example.com` 未转发 `/__silkgate/` 路径，在访客已有共享 `cookie_domain` 凭证后也可在 `<head>` 引入 `<script src="https://api.example.com/__silkgate/sdk.js"></script>`。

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
