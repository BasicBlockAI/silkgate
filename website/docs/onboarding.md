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

Open **Live Inspector → Observed**, search for a path you recognize, such as `/api/webhook/stripe`, and expand the row. Click **Exempt path**. This puts an exact-path rule first. A different callback needs its own rule.

Check the domain shown in the event. When a domain is available, **Exempt path** applies only to that domain.

If you use `[[sites]]` or host-specific routes, events without a valid domain have no **Exempt path** button. To exempt a path on every domain, open **Policy Studio → Route rules** and leave **Domain (optional)** blank.

To exempt a group of callbacks, open **Policy Studio → Route rules**. Keep only the paths your app uses and place those rules above `/api/*` and `/*`. Your app must still check logins and callback signatures. The example applies to all domains unless you add `host` to a rule.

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

Try `/api/webhook/stripe` and `/api/chat` in **Route simulator**. The first should be exempt and the second should still be protected. For rules with `host`, include the domain in both test addresses, such as `chat.example.com/api/chat`.

The simulator checks protection rules—and previews which `[[sites]]` backend matches when you include a domain. To verify live connectivity through Nginx and your origin, follow the [local test in A6](/docs/#nginx-multi-site).

Don't exempt every observed row. A browser's first page visit is supposed to appear here too. [If both clients share a URL, split the paths first.](/docs/configuration#shared-api)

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

In **Overview**, the **Traffic trends** chart keeps `1h`, `6h`, `24h` and `7d` history (for all traffic or per site) across restarts. Click a bar to search retained request logs for that window under **Disk audit logs**. If you want to retain request logs on disk for later search or CSV/JSONL export—either security events or passed requests too (`exclude_*` rules still apply)—turn on file logging under **Policy Studio → Advanced settings → Request Audit & Event Logs (JSONL)**.

For text edits, open **Policy Studio → silkgate.toml**, click **Validate**, then **Apply & hot-reload**. It edits the same file as the visual builder.

To add or change a domain's backend, open **Policy Studio → Route rules → Domains and backends** and click **Add site**, or edit `[[sites]]` in **Policy Studio → silkgate.toml**. Changes apply immediately. Only listener ports and startup key paths require restarting SilkGate on the server.

[Browse five route recipes](/docs/configuration).
