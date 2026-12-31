# How Browser Checks Work

Imagine opening a classmate's blog, reading another post and then asking its chat assistant a question. SilkGate can make four different checks along the way. The times below describe individual operations. Network delay and the time your app spends generating a reply are extra.

## 1. Has this browser already passed?

After a successful check, the site sends a **pass cookie**, a 60-character value your browser saves and sends back with later requests. SilkGate can check a returning visitor's pass in memory in about 100 nanoseconds (`~100 ns`), or one ten-thousandth of a millisecond. Your app still decides whether the visitor is signed in.

The pass is tied to how the browser talks to the server. A direct HTTPS connection reveals the options the browser offers when setting up encryption (the **TLS handshake**). With Nginx, SilkGate can use the details Nginx forwards. With a CDN, it can use the browser's HTTP headers instead.

That's why a phone can normally move from Wi-Fi to 5G without a new check, while copying the cookie into Python or `curl` with different connection details can fail. [See what a pass contains](/architecture#pass-and-api).

## 2. What happens on a first visit?

On a protected page, the browser runs a small program in **WebAssembly (WASM)**, a format browsers can run directly. It checks whether the browser behaves consistently when displaying a page and doing work in the background. SilkGate evaluates the result on the server.

The silent check takes `< 15 ms` of local browser work. It avoids slow proof-of-work puzzles that repeatedly calculate hashes. The status card waits `200 ms` before appearing, so a quick check may finish before you see it. By default, the app's HTML, JavaScript and JSON then pass through unchanged (unless you turn on `auto_inject_sdk = true` to add `<script src="/__silkgate/sdk.js">` in `<head>`).

## 3. Why did I see a checkbox?

A login page may explicitly require a click. A VPN using a cloud network or an unusual browser setup can also prompt a second check. Those signals alone give the visitor a way to continue. An explicit block rule is a separate decision.

Click, tap, use a screen reader, or press **Tab** to focus the checkbox and **Space** or **Enter** to confirm. After two minutes, reopen the page for a fresh check. [See the checkbox flow](/architecture#kinematics).

## 4. Has this API call already been used? {#signatures}

With `require_dynamic_sig = true`, the page script gives each API call a single-use signature in the `X-Silkgate-Sig` header. It covers the request method, destination host, path, query and a sequence number. Changing the URL or host, or sending the same signed request twice, fails verification. Checking the signature and whether it was used takes `~150 ns`.

Suppose your tab starts requests 46 and 47 together. Number 47 arrives first. SilkGate remembers which numbers it has seen in a **sliding window of 2,048 requests per tab**. Number 46 can still arrive late within that window. A second copy of 47 gets `403` in Enforce.

`session_rpm` separately limits how often the session can call a route. These counts and used numbers are local to each running instance. [Set up signing and limits](/docs/api-shield).
