# Your First Day in the Web Console

Keep two tabs open, one for your site and one for the console. Sign in with `sgadmin` and the password from [first startup](/docs/#credentials). You can change it with **Change password**.

## 1. Check that you're observing

Look for **Observing** at the top. If needed, open **Policy Studio → Visual builder**, choose **Observe** and click **Apply & Hot-Reload (0ms)**. This is the same setting in the file.

```toml
[security]
protection_mode = "observe"
```

In this mode a log entry saying a request *would* get `403` is a prediction. Your app still receives the request and can return its own errors.

## 2. Use your site the way your visitors do

- Open an article, log in, search and submit a form. For a chat app, send a message and wait for the last word.
- Try the same flows in your mobile app or WeChat mini-program. Ask your payment provider to send a **test** notification. Check your backend log for its path and response.
- Include automated callers. Watch a scheduled health check, a feed reader and any partner integration you use. Allow enough time for each to run.

## 3. Exempt known paths and download GeoIP

Open **Live Inspector → Observed**, search for a path you recognize, such as `/api/webhook/stripe`, and expand the row. Click **Exempt path**. This immediately puts that exact path first. A different callback needs its own rule. When multiple domains are configured (`[[sites]]` or domain-scoped `[[routes]]`), each event displays its domain and **Exempt path** scopes the new exemption to that domain automatically so other sites on the server stay protected (malformed requests without a valid `Host` omit the 1-click button; leave **Domain (optional)** blank in **Policy Studio → Route rules** if a rule should cover every domain).

For a whole family of callbacks, use **Policy Studio → Route rules**. Add the following rules above `/api/*` and `/*` only if these are your real paths. Keep your app's login and signature checks.

```toml
[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/api/mobile/*"
level = "exempt"

[[routes]]
pattern = "/healthz"
level = "exempt"
```

Try `/api/webhook/stripe` and `/api/chat` in **Route simulator** (or include a domain, such as `chat.example.com/api/chat`, to check both the matching rule and its `[[sites]]` backend). The first should be exempt and the second should still be protected. Don't exempt every observed row. A browser's first page visit is supposed to appear here too. [If both clients share a URL, split the paths first.](/docs/configuration#shared-api)

Save any edits. In **Overview**, click **Download GeoIP DB** in the top notice if it appears. It adds country and network labels for new traffic. [See how cloud networks affect checks.](/docs/bots-and-geoip)

## 4. Turn on Enforce and repeat your test

In **Policy Studio → Visual builder**, select **Enforce** and apply. Look for **Enforcing**. Open your site in a private window and repeat step 2, including the test callback. Confirm it arrived in the app.

**Something stopped working?** Switch back to **Observe** and apply immediately. No restart is needed. Look up the failing path, check its first matching rule and [follow the error in the FAQ](/docs/faq).

## Reading the last 200 events

The **Observed** filter shows predictions. Clear it to see actual checks after switching modes.

| Status | What happened | What to do |
| --- | --- | --- |
| Pending | The browser is working or waiting for a click. | Give it a moment. |
| Passed | The background check or click succeeded. | If the app still fails, check its own logs. |
| Failed | The browser sent a result that didn't pass. | Expand the row and check the reason. |
| Abandoned (Unverified · Blocked) | No result arrived in time. The visitor may have closed the tab. | Look for a pattern before blocking anyone. |

For text edits, open **Policy Studio → silkgate.toml**, click **Validate**, then **Apply & hot-reload**. It edits the same file as the visual builder (upstream `[[sites]]` and `[server].target` addresses stay read-only in the browser; edit `/etc/silkgate/silkgate.toml` over SSH and run `sudo systemctl reload silkgate` when adding a new domain backend). [Browse five route recipes](/docs/configuration).
