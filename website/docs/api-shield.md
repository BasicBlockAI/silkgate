# Limit and Sign Browser API Calls

A single page view can lead to a hundred searches or a paid text message. Start with the endpoint that costs you time or money. You can use either control on its own.

| What you notice | What to try |
| --- | --- |
| A script calls `/api/chat`, `/api/search` or `/api/sms` repeatedly. | `session_rpm` caps the number of requests a verified browser session can make per minute. No page changes required. |
| Someone copies a browser cookie into Python or `curl`, or resends a captured request. | `require_dynamic_sig = true` asks for a fresh signature on each call. Install the script below first. |

## 1. Set a limit that leaves room for normal use

Watch a busy session, including retries, then choose a limit above that peak. Put this rule **before** `/api/*` and `/*`. It counts requests that start a chat. Each piece of a streamed reply is part of the same request.

```toml
[[routes]]
pattern = "/api/chat"
level = "silent"
session_rpm = 30
```

**What about campus Wi-Fi?** You and your roommate share an IP but have different passes. You each get 30 requests per minute on this rule. If you make a 31st in the same window, only you get `429`. Wait the number of seconds in `Retry-After`. Tabs sharing your pass share your budget.

For SMS, also keep limits per phone number and account in your app. A browser session is different from a customer account.

## 2. Add the signing script only if needed

The SDK adds `X-Silkgate-Sig` to browser `fetch` and `XMLHttpRequest` calls on the **same origin**. The protocol, domain and port must match the page. For example, on `https://example.com`, the SDK signs a `fetch` request to `/api/chat` but skips requests to `https://api.example.com`. It also skips server-side Next.js requests, ordinary form submissions and native `EventSource` connections.

If your page is at `https://www.example.com` and your API is at `https://api.example.com`, you can share the pass cookie:

1. Check that you trust every subdomain under `example.com`.
2. Set `cookie_domain = "example.com"` under `[security]`.
3. Add `credentials: "include"` to the browser's `fetch` call. For `XMLHttpRequest`, set `withCredentials = true`.
4. Have the API return `Access-Control-Allow-Origin: https://www.example.com` and `Access-Control-Allow-Credentials: true`.

Sharing the cookie keeps the same session. Requests share a `session_rpm` quota only when they match the same rule on the same SilkGate instance. Separate rules have separate quotas.

Keep `require_dynamic_sig = false` for these cross-origin calls. To require signatures, proxy `/api/*` through the page's own domain and call those same-origin URLs.

### HTML or Vite with Vue or React

Edit the page template or the project's `index.html`. Insert the SDK once in `<head>` **before your app scripts**. Keep your existing entry filename, such as `/src/main.tsx`, `/src/main.js` or `/src/main.ts`.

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

### Next.js App Router

In `app/layout.tsx` (or `src/app/layout.tsx`), add the import and the `Script` element to your existing root layout. [Next.js places `beforeInteractive` scripts in the page head](https://nextjs.org/docs/app/api-reference/components/script#beforeinteractive).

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

Rebuild and deploy the frontend. Keep the entry page on `silent` so it can earn a pass. Open the page through SilkGate and check that `/__silkgate/sdk.js` returns JavaScript in the browser’s **Network** panel.

## 3. Require signatures and test a real call

For chat alone, add `require_dynamic_sig = true` to the first example. Use the broader **alternative** below only if all other `/api/*` calls come from the signed page. Put webhooks, mobile and partner exceptions first. [Separate shared URLs](/docs/configuration#shared-api) before enforcing.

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

A wildcard shares one quota across matching paths. For separate budgets give search and chat separate rules.

1. Test in Enforce on a staging site or after the [onboarding checks](/docs/onboarding). Reload a protected page to get a pass. Observe alone doesn't issue one to a new visitor.
2. Send a message. In **Network**, inspect the API request headers for `X-Silkgate-Sig`. SilkGate removes it before the backend sees the request.
3. If you see `403`, check the page pass, `/__silkgate/sdk-init` and the request's host. Return to Observe if legitimate calls fail. Keep login and payment checks in your backend.

[How one-time signatures handle simultaneous requests](/docs/security-model#signatures)
