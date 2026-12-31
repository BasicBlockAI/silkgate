import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

const {
  validateCookieDomainInput, validateContactEmailInput, validateIpCidrListInput, validateLegalUrlInput,
} = loadTsModule("../src/utils/field-validators.ts");
const { formatGatewayErrorDetail, extractTomlErrorLocation, tomlLineRange } = loadTsModule("../src/utils/error-messages.ts");
const { LOCALES } = loadTsModule("../src/i18n/index.ts");
const { changedPolicy, createDraft } = loadTsModule("../src/utils/draft.ts");

describe("Advanced policy field validation", () => {
  it("accepts host-only cookies and DNS parent domains, including the server's optional leading dot", () => {
    for (const value of ["", "example.com", ".Example.com", "cloud-2.eu.example.org", "a".repeat(63) + ".net"]) {
      assert.equal(validateCookieDomainInput(value), null, value);
    }
  });

  it("rejects IP literals, schemes, malformed DNS labels and overlong names", () => {
    for (const value of [
      "127.0.0.1", "::1", "[::1]", "http://a.b", "a.b:443", "a.b/", "a.b ", "a. b", "a..b", "..a.b",
      "-a.b", "a-.b", "a_b.org", "a.b.", "localhost", "org", "a.123", "a".repeat(64) + ".net", "a.".repeat(127) + "b",
    ]) assert.equal(validateCookieDomainInput(value), "cookieDomain", value);
  });

  it("accepts empty lists, mixed separators and both IPv4 and IPv6 prefix boundaries", () => {
    for (const value of [
      "", " ,\r\n ", "10.0.0.0/8, 192.0.2.8/32\r\n2001:db8::/16\n2001:db8::2/128,",
      "2001:db8:0:1:2:3:4:F", "::ffff:192.0.2.1", "::2/127", "0.0.0.0", "::/128",
    ]) {
      assert.equal(validateIpCidrListInput(value, "allow"), null, value);
      assert.equal(validateIpCidrListInput(value, "deny"), null, value);
    }
  });

  it("requires valid decimal octets and a single valid prefix", () => {
    for (const value of [
      "1.2.3", "1.2.3.4.5", "10.02.0.1", "1.2.3.256", "192.0.2.1/-1", "0.0.0.0/33", "1.1.1.1/",
      "1.1.1.1/8/9", "1.1.1.1/1.2", "1.1.1.1\nbogus", "example.org", "10.2.3.4 10.2.3.5",
    ]) assert.equal(validateIpCidrListInput(value, "allow"), "invalidIp", value);
  });

  it("rejects multiple compression gaps, bad word counts and malformed IPv6 tails", () => {
    for (const value of [
      "2001:db8::/129", "::1/xx", "::1::", ":::1", ":1:2:3:4:5:6:7", "12345::", "abcd:beef",
      "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8", "::ffff:192.0.2.256", "fe80::1%eth0", "[::1]",
    ]) assert.equal(validateIpCidrListInput(value, "deny"), "invalidIp", value);
  });

  it("permits loopback only for allow rules, including networks containing IPv6 localhost", () => {
    for (const value of ["127.0.0.1", "127.255.54.31/32", "127.0.0.0/8", "::1", "0:0:0:0:0:0:0:1", "::/127", "::2/126"]) {
      assert.equal(validateIpCidrListInput(value, "deny"), "loopback", value);
      assert.equal(validateIpCidrListInput(value, "allow"), null, value);
    }
  });

  it("enforces the editor's minimum deny prefixes only in deny mode", () => {
    for (const value of ["0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/15"]) {
      assert.equal(validateIpCidrListInput(value, "deny"), "broadCidr", value);
      assert.equal(validateIpCidrListInput(value, "allow"), null, value);
    }
  });

  it("validates optional contact addresses before submitting them", () => {
    for (const value of ["", "ops+support@example.com", "a.b-c_d@eu.example.net"]) {
      assert.equal(validateContactEmailInput(value), null);
    }
    for (const value of ["ops", "@example.com", "ops@", "a@b@c.d", "a@-b.com", "a b@c.de", "a@c.de\n", "a\x01@b.co", "x".repeat(128) + "@a.b"]) {
      assert.equal(validateContactEmailInput(value), "contactEmail", value);
    }
  });

  it("accepts origin paths and full HTTP links and rejects malformed legal URLs", () => {
    for (const value of ["", "/", "/privacy?lang=en", "https://example.org/legal", "http://localhost:4000/"]) {
      assert.equal(validateLegalUrlInput(value), null, value);
    }
    for (const value of ["//example.org", "/\\evil", "/a b", "/a\t", "https://", "http:///a", "https://host:bad", "ftp://a", "legal", "/" + "中".repeat(86)]) {
      assert.equal(validateLegalUrlInput(value), "legalUrl", value);
    }
  });

  it("serializes newlines as separate addresses and keeps existing wider networks out of unrelated patches", () => {
    const config = {
      security: { allow_ips: [], deny_ips: ["2001::/16"] },
      challenge: {}, geoip: { escalate_asns: [], deny_asns: [] }, routes: [],
    };
    const draft = createDraft(config);
    const patch = (fields) => changedPolicy(config, { ...draft, advanced: { ...draft.advanced, ...fields } });
    assert.deepEqual(patch({ allowIpsInput: "127.0.0.1,\n::1" }), { allow_ips: ["127.0.0.1", "::1"] });
    for (const fields of [{ legalUrl: "//" }, { contactEmail: "typo" }, { denyIpsInput: "::1" }, { cookieDomain: " " }]) {
      assert.equal(patch(fields), null);
    }
  });
});

describe("Gateway error copy", () => {
  const cases = {
    loopback: ["must not block loopback", "security.deny_ips entry 127.0.0.1", "::1 in deny list"],
    broadCidr: ["too broad", "prefix length", "is overly broad (minimum prefix /8 IPv4 or /16 IPv6)"],
    invalidIp: ["invalid IP or CIDR", "invalid IP address or CIDR prefix"],
    reservedAsn: ["reserved or private-use ASN", "private ASN", "ASN 0"],
    cookieDomain: ["security.cookie_domain is invalid"],
    contactEmail: ["challenge.contact_email is missing @"],
    legalUrl: ["invalid challenge.legal_url"],
    alertWebhookRequired: ["`alerts.webhook_url` must be configured when `alerts.enabled = true`", "webhook_url is required"],
    alertWebhookHttps: ["official bot webhook host `open.feishu.cn` requires `https://`"],
    alertTelegramChatId: ["Telegram webhook URL must include `?chat_id=<CHAT_ID>`"],
    alertSecret: ["`alerts.secret` must be 1..=256 printable ASCII characters"],
    immutable: ["immutable over HTTP hot reload", "require a process restart", "tls is a startup listener"],
    bodyTooLarge: ["request_body_too_large", "HTTP 413"],
    csrf: ["csrf_header_required"],
    csrfOrigin: ["csrf_origin_mismatch"],
    rateLimited: ["rate_limited", "admin_login_rate_limited (13s)"],
    geoIp: ["GeoIP download failed", "invalid checksum", "SHA-256 mismatch", "HTTP request failed for file.mmdb"],
    network: ["NetworkError", "Failed to fetch"],
  };
  for (const [kind, variants] of Object.entries(cases)) {
    it("localizes " + kind + " in English and Simplified Chinese", () => {
      for (const raw of variants) {
        for (const messages of Object.values(LOCALES)) {
          assert.equal(formatGatewayErrorDetail("  " + raw + "\n", messages), messages.errors[kind]);
        }
        assert.match(formatGatewayErrorDetail(raw, LOCALES["zh-CN"]), /\p{Script=Han}/u);
      }
    });
  }
  it("keeps unrecognized server details and TOML parser code excerpts intact", () => {
    const tomlSyntaxExcerpt = [
      "TOML parse error at line 4, column 1",
      "  |",
      '4 | target = "http://127.0.0.1:19082"',
      '5 | cookie_domain = "example.com"',
      "  | ^^^^^^",
      "invalid array",
    ].join("\n");
    for (const raw of [
      "",
      "unknown field\n  additional diagnostic",
      "ASN 01234",
      "host 2001:db8::1",
      "upstream target 127.0.0.1:8080 refused connection",
      "admin.auth_token contains non-printable bytes",
      tomlSyntaxExcerpt,
    ]) {
      assert.equal(formatGatewayErrorDetail(" " + raw + " ", LOCALES["zh-CN"]), raw);
    }
  });
});

describe("TOML locations", () => {
  it("reads one-based lines and optional columns in parser diagnostics", () => {
    assert.deepEqual(extractTomlErrorLocation("TOML parse error at line 12, column 5\n  excerpt"), { line: 12, column: 5 });
    assert.deepEqual(extractTomlErrorLocation("at line 12"), { line: 12 });
    assert.deepEqual(extractTomlErrorLocation("Line 2 column 9"), { line: 2, column: 9 });
  });

  it("ignores missing, zero and unsafe line numbers", () => {
    for (const error of ["inline 4", "column 1", "line 0", "line -4", "line 9007199254740993"]) {
      assert.equal(extractTomlErrorLocation(error), null);
    }
  });

  it("selects full UTF-16 lines without terminators, including empty and final lines", () => {
    const source = "😀\r\n\n中文\n";
    assert.deepEqual(tomlLineRange(source, 1), { start: 0, end: 2 });
    assert.deepEqual(tomlLineRange(source, 2), { start: 4, end: 4 });
    assert.deepEqual(tomlLineRange(source, 3), { start: 5, end: 7 });
    assert.deepEqual(tomlLineRange(source, 4), { start: 8, end: 8 });
    assert.deepEqual(tomlLineRange("end", 1), { start: 0, end: 3 });
    assert.equal(tomlLineRange(source, 5), null);
    assert.equal(tomlLineRange(source, 0), null);
  });
});
