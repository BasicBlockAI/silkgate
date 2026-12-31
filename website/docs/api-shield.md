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

## 2. Load `sdk.js` automatically or with one `<script>` tag

The SDK adds a single-use `X-Silkgate-Sig` signature to browser `fetch` and `XMLHttpRequest` calls targeting the current site and other domains you authorize below. It leaves other third-party requests (such as S3, Stripe or analytics) unchanged. Server-side Next.js fetches, plain HTML form posts and native `EventSource` connections do not use `sdk.js`.

Choose **either** way to load the script before turning on `require_dynamic_sig = true`:

- **Automatic `<head>` injection (`auto_inject_sdk = true`):** Off by default, and applies to sites using signed APIs. Enable **Auto-inject `sdk.js` into HTML `<head>`** under **Policy Studio → Route rules** (or set `auto_inject_sdk = true` under `[security]`). It reuses any `Content-Security-Policy` script `'nonce-...'` token and skips injection when CSP disallows loading the SDK or when `sdk.js` is already present. SilkGate's native reverse proxy inserts the script on eligible uncompressed `200 OK` HTML navigations before app `<script>` and `<base>` tags; `silkgate-nginx` inserts an absolute SDK URL before `</head>` (load the SDK manually earlier if an inline `<head>` script calls signed APIs before `</head>`).
- **Manual `<script>` tag (works in every deployment mode, including external Caddy/Traefik `ForwardAuth`):** Add `<script src="/__silkgate/sdk.js"></script>` once in `<head>` before your app scripts, as shown below.

### Frontend and API on separate subdomains (`www.example.com` → `api.example.com`) {#cross-subdomain}

If your frontend runs on `https://www.example.com` and calls `https://api.example.com`, you do not need to proxy `/api/*` back under `www`:

1. **Choose the shared trust scope:** If all services on subdomains under `example.com` are trusted and should share the pass cookie, set `cookie_domain = "example.com"` under `[security]` (or use **Enable shared domain: example.com** under **Policy Studio → Route rules**). If you only want cross-subdomain API signing without sharing the pass cookie, set `api_sig_domains = ["example.com"]` instead. Include only domains you trust.
2. **CORS preflights:** Keep your API's existing CORS origin permissions. SilkGate's reverse proxy and `silkgate-nginx` handle `OPTIONS` preflights for the signature header automatically. With external Caddy or Traefik `ForwardAuth`, add `X-Silkgate-Sig` to `Access-Control-Allow-Headers` and `X-Silkgate-Sig-Error, Retry-After` to `Access-Control-Expose-Headers`.
3. **Cookie login vs. Bearer JWT:**
   - For cookie-based app login, send `credentials: "include"` with `fetch` (or `withCredentials = true` on `XMLHttpRequest`), and configure your API to return the exact frontend `Origin` plus `Access-Control-Allow-Credentials: true`.
   - For `Authorization: Bearer` JWT login, keep sending `Authorization` (`credentials: "same-origin"` works without cross-origin cookies) and allow `Authorization` in your API's CORS settings. SilkGate signatures do not replace app authentication.

Keep the frontend entry page routed through SilkGate on `silent` so first-time visitors obtain a pass before calling signed APIs.

#### Loading `sdk.js` from the API domain on a static frontend

If a static frontend under your trusted domain does not route `/__silkgate/` locally, it can load the script from your API domain after the browser holds a pass usable by SDK initialization: `<script src="https://api.example.com/__silkgate/sdk.js" data-domains="example.com"></script>`. The comma-separated `data-domains` attribute tells the browser which additional targets to sign; the server must authorize those domains via `cookie_domain` or `api_sig_domains` too, and third-party hosting domains have different cookie constraints from your own subdomains.

Unrelated domains hosted on the same SilkGate server (such as `other-site.org`) never appear in `sdk.js` and cannot accept `example.com` signatures. Requests share a `session_rpm` quota when they match the same rule on the same SilkGate instance.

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
