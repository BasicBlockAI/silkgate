# Security Policy

SilkGate sits directly in front of origin web applications and APIs, so we treat cryptographic integrity, proxy header trust boundaries, memory bounds, and zero-false-positive guarantees as top-priority security invariants.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability Privately

**Please do NOT report security vulnerabilities or verification bypasses through public GitHub Issues, Discussions, or Pull Requests.**

Use **GitHub Private Vulnerability Reporting** on this repository:
1. Open the repository's **Security** tab on GitHub.
2. Click **Report a vulnerability** (`Security -> Advisories -> New draft security advisory`).
3. Include:
   - Affected SilkGate version / commit hash and deployment topology (`Standalone HTTPS`, `Nginx Reverse-Proxy Chain`, `ForwardAuth`, or `silkgate-nginx`);
   - Minimal sanitized `silkgate.toml` snippet reproducing the issue (**never upload real `master.key`, `admin.cred`, or production tokens**);
   - Step-by-step proof of concept (`curl` commands, HTTP request trace, or reproduction script) and concrete security impact.

We aim to acknowledge new private reports within **48 hours** and coordinate disclosure and release patches once a fix is verified.

## In-Scope Security Issues

- Client IP spoofing or `X-Forwarded-*` / `X-Silkgate-TLS-*` trust-boundary bypasses when `server.trusted_proxies` is properly configured;
- Cryptographic flaws in AEAD pass cookies, `challenge_token`, `X-Silkgate-Sig` dynamic API verification, `ReplayWindow` enforcement, or Web Admin `PBKDF2` / session authentication;
- Web Admin authentication or session bypass, CSRF, or unauthenticated configuration-injection vulnerabilities;
- HTTP request smuggling, URI normalization / route-matching bypasses, Web Cache Deception leaks across static-asset exemptions, or `FCrDNS` / remote-feed SSRF & CIDR-poisoning flaws;
- Remote panic, crash, or unbounded memory growth (`OOM`) reachable over untrusted network input.

## Out of Scope

- Volumetric L3/L4 bandwidth saturation DDoS floods (SilkGate is an L7 origin gateway designed to operate alongside network-layer DDoS mitigation);
- Non-browser routes explicitly configured as `level = "exempt"` by the site operator without upstream authentication;
- Post-authentication Web Admin configuration and diagnostic capabilities (`PUT /api/config`, `PUT /api/config/toml`, `POST /api/bots/discover-origin`, including configuring `server.target`, `[[sites]]` HTTP/HTTPS or `unix://` origins, certificate/GeoIP/event-log paths, and probing configured or draft origin endpoints): authenticated Web Admin access is an intentional gateway operator privilege boundary, whereas authentication bypass or CSRF flaws remain strictly in scope.
