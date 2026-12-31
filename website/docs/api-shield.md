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

The SDK adds a single-use `X-Silkgate-Sig` signature to browser `fetch` and `XMLHttpRequest` calls targeting the same origin (and any sibling subdomains you authorize below). Third-party domains such as S3, Stripe or analytics are never touched, so their requests and CORS preflights stay unchanged. Server-side Next.js fetches, plain HTML form posts and native `EventSource` connections also do not use `sdk.js`.

Choose **either** way to load the script before turning on `require_dynamic_sig = true`:

- **No frontend edit (reverse-proxy mode and `silkgate-nginx`):** In the Web Console, open **Policy Studio → Route rules** and turn on **Auto-inject `sdk.js` into HTML `<head>`** (or set `auto_inject_sdk = true` under `[security]`). SilkGate inserts `<script src="/__silkgate/sdk.js"></script>` into `<head>` on `200 OK` HTML navigations, skips duplicate wrapping if `sdk.js` is already present, and reuses any `Content-Security-Policy` script `'nonce-...'` token automatically.
- **Manual `<script>` tag (works in every deployment mode, including external Caddy/Traefik `ForwardAuth`):** Add `<script src="/__silkgate/sdk.js"></script>` once in `<head>` before your app scripts, as shown below.

### Frontend and API on separate subdomains (`www.example.com` → `api.example.com`) {#cross-subdomain}

If your frontend runs on `https://www.example.com` and calls `https://api.example.com`, you do **not** need to proxy `/api/*` back under `www` or rewrite your backend CORS allowlist for `X-Silkgate-Sig`:

1. Confirm that you trust the subdomains under `example.com`, then set `cookie_domain = "example.com"` under `[security]` (or click **Enable shared domain: example.com** directly in **Policy Studio → Route rules**). If you only want cross-subdomain API signing without sharing the navigation pass cookie, set `api_sig_domains = ["example.com"]` instead.
2. Keep your API's normal CORS configuration allowing `https://www.example.com` (`Access-Control-Allow-Origin: https://www.example.com`). In reverse-proxy mode and `silkgate-nginx`, SilkGate strips `x-silkgate-sig` from authorized sibling `OPTIONS` preflights before forwarding to your backend and appends it to the approved CORS response automatically, so strict frameworks like FastAPI, Spring or Go `rs/cors` need zero code changes. (In external Caddy/Traefik `ForwardAuth`, where the outer proxy forwards directly to the backend, add `X-Silkgate-Sig` to `Access-Control-Allow-Headers` and `X-Silkgate-Sig-Error, Retry-After` to `Access-Control-Expose-Headers`.)
3. Both cookie-authenticated (`credentials: "include"`) and `Authorization: Bearer` JWT calls (`credentials: "same-origin"` without cross-origin cookies) work out of the box. Keep the frontend entry page routed through SilkGate on `silent` so first-time visitors obtain a pass before `sdk.js` signs API requests (if `www.example.com` itself only uses `ForwardAuth` or serves static HTML without `/__silkgate/` routed on `www`, load `<script src="https://api.example.com/__silkgate/sdk.js"></script>` after the visitor has a valid `cookie_domain` pass).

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
