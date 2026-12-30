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

## 2. 需要每次验签时，再给网页加脚本

SDK 会给浏览器里的**同源** `fetch` 和 `XMLHttpRequest` 请求加上 `X-Silkgate-Sig`。同源指协议、域名和端口都相同。例如，在 `https://example.com` 页面上用 `fetch` 调用 `/api/chat` 时，SDK 会给请求签名。调用 `https://api.example.com` 时则不会签名。Next.js 服务端请求、普通表单提交和原生 `EventSource` 连接也不带签名。

如果网页在 `https://www.example.com`，接口在 `https://api.example.com`，可以让它们共用通行 Cookie：

1. 先确认 `example.com` 下的所有子域名都可信。
2. 在 `[security]` 里填 `cookie_domain = "example.com"`。
3. 给浏览器的 `fetch` 加上 `credentials: "include"`。使用 `XMLHttpRequest` 时，设置 `withCredentials = true`。
4. 让接口返回 `Access-Control-Allow-Origin: https://www.example.com` 和 `Access-Control-Allow-Credentials: true`。

共用 Cookie 后，请求会使用同一个会话。只有在同一个 SilkGate 服务里命中同一条规则，才会共用 `session_rpm` 额度。不同规则仍分别计数。

这些跨域请求要保留 `require_dynamic_sig = false`。需要签名时，请在网页所在域名下将 `/api/*` 反向代理到 API 后端，让前端调用同源地址。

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
