import crypto from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  buildForwardHeaders,
  createSlidingWindowLimiter,
  isBlockedAddress,
  isHostAllowed,
  isPathAllowed,
  readBodyWithLimit,
  sanitizeTargetForLog,
  signStandardWebhook,
  substituteTemplate,
  validateWebhookHookUrl
} from "./agent-vault-ce-security-fns";

describe("S2 isBlockedAddress", () => {
  it.each([
    "[::1]",
    "::1",
    "::ffff:7f00:1",
    "::ffff:127.0.0.1",
    "100.64.0.1",
    "fe80::1",
    "fc00::1",
    "fd12:3456::1",
    "0.0.0.0",
    "::",
    "10.1.2.3",
    "172.16.0.1",
    "192.168.1.1",
    "127.0.0.1"
  ])("blocks private/loopback address %s", (ip) => {
    expect(isBlockedAddress(ip, { allowPrivateNetwork: false })).toBe(true);
  });

  it.each(["169.254.169.254", "169.254.170.2", "fd00:ec2::254", "::ffff:a9fe:a9fe"])(
    "always blocks metadata address %s even with allowPrivateNetwork",
    (ip) => {
      expect(isBlockedAddress(ip, { allowPrivateNetwork: true })).toBe(true);
    }
  );

  it("allows private addresses only with allowPrivateNetwork", () => {
    expect(isBlockedAddress("10.0.0.5", { allowPrivateNetwork: true })).toBe(false);
  });

  it("does not block public addresses", () => {
    expect(isBlockedAddress("93.184.216.34", { allowPrivateNetwork: false })).toBe(false);
    expect(isBlockedAddress("2606:2800:220:1:248:1893:25c8:1946", { allowPrivateNetwork: false })).toBe(false);
  });

  it("does not treat domain names starting with fc/fd as private", () => {
    expect(isBlockedAddress("fcdn.example.com", { allowPrivateNetwork: false })).toBe(false);
  });

  it("rejects unparsable input (fail closed)", () => {
    expect(isBlockedAddress("", { allowPrivateNetwork: true })).toBe(true);
    expect(isBlockedAddress("999.1.1.1", { allowPrivateNetwork: true })).toBe(true);
  });
});

describe("S5 isHostAllowed", () => {
  it("denies when allowedHosts is empty", () => {
    expect(isHostAllowed("api.example.com", "", [])).toBe(false);
  });

  it("matches exact host and host:port", () => {
    expect(isHostAllowed("api.example.com", "", ["api.example.com"])).toBe(true);
    expect(isHostAllowed("api.example.com", "8443", ["api.example.com:8443"])).toBe(true);
    expect(isHostAllowed("other.example.com", "", ["api.example.com"])).toBe(false);
  });

  it("S9: *.x.y matches exactly one label", () => {
    expect(isHostAllowed("a.example.com", "", ["*.example.com"])).toBe(true);
    expect(isHostAllowed("a.b.example.com", "", ["*.example.com"])).toBe(false);
    expect(isHostAllowed("example.com", "", ["*.example.com"])).toBe(false);
  });

  it("a bare * allows any host", () => {
    expect(isHostAllowed("anything.test", "", ["*"])).toBe(true);
  });
});

describe("S9 isPathAllowed", () => {
  it("matches single-segment and trailing globs without RegExp", () => {
    expect(isPathAllowed("/v1/chat", ["/v1/*"])).toBe(true);
    expect(isPathAllowed("/v1/chat/completions", ["/v1/*"])).toBe(true);
    expect(isPathAllowed("/v2/chat", ["/v1/*"])).toBe(false);
    expect(isPathAllowed("/v1/a", ["/v1/a"])).toBe(true);
    expect(isPathAllowed("/v1/ab", ["/v1/a"])).toBe(false);
  });

  it("treats regex metacharacters literally and is safe from ReDoS input", () => {
    expect(isPathAllowed("/a.b", ["/a.b"])).toBe(true);
    expect(isPathAllowed("/axb", ["/a.b"])).toBe(false);
    const evil = `/${"a".repeat(50_000)}!`;
    const start = Date.now();
    expect(isPathAllowed(evil, ["/(a+)+$", "/*/*/*/*/*/*/*/*/*/x"])).toBe(false);
    expect(Date.now() - start).toBeLessThan(500);
  });

  it("empty pattern list allows all paths", () => {
    expect(isPathAllowed("/anything", [])).toBe(true);
  });
});

describe("S3 buildForwardHeaders", () => {
  it("strips injected-header collisions case-insensitively and hop-by-hop headers, injected value wins", () => {
    const out = buildForwardHeaders(
      {
        "X-API-Key": "agent-supplied",
        "x-api-key": "agent-supplied-2",
        Cookie: "a=b",
        "Proxy-Authorization": "Basic zzz",
        "X-Forwarded-For": "1.2.3.4",
        Connection: "x-custom, keep-alive",
        "X-Custom": "hop",
        "Transfer-Encoding": "chunked",
        Host: "evil.test",
        Authorization: "Bearer agent",
        "Content-Length": "999",
        "Content-Type": "application/json"
      },
      { "x-api-key": "REAL" }
    );
    const lowered = Object.keys(out).map((k) => k.toLowerCase());
    expect(lowered.filter((k) => k === "x-api-key")).toHaveLength(1);
    expect(out["x-api-key"]).toBe("REAL");
    expect(lowered).not.toContain("cookie");
    expect(lowered).not.toContain("proxy-authorization");
    expect(lowered).not.toContain("x-forwarded-for");
    expect(lowered).not.toContain("connection");
    expect(lowered).not.toContain("x-custom");
    expect(lowered).not.toContain("transfer-encoding");
    expect(lowered).not.toContain("host");
    expect(lowered).not.toContain("authorization");
    expect(lowered).not.toContain("content-length");
    expect(out["Content-Type"]).toBe("application/json");
  });

  it("injected Authorization replaces any agent value", () => {
    const out = buildForwardHeaders({ authorization: "Bearer agent" }, { Authorization: "Bearer real" });
    expect(Object.entries(out).filter(([k]) => k.toLowerCase() === "authorization")).toEqual([
      ["Authorization", "Bearer real"]
    ]);
  });
});

describe("S4 webhook hook URL and signing", () => {
  it("rejects non-https, userinfo, query and fragment", () => {
    expect(validateWebhookHookUrl("http://hooks.example.com/x").ok).toBe(false);
    expect(validateWebhookHookUrl("https://user:pw@hooks.example.com/x").ok).toBe(false);
    expect(validateWebhookHookUrl("https://hooks.example.com/x?token=1").ok).toBe(false);
    expect(validateWebhookHookUrl("https://hooks.example.com/x#frag").ok).toBe(false);
    expect(validateWebhookHookUrl("not a url").ok).toBe(false);
    expect(validateWebhookHookUrl("https://hooks.example.com/x").ok).toBe(true);
  });

  it("produces Standard Webhooks signature v1,base64(hmac-sha256(id.timestamp.body))", () => {
    const secret = Buffer.from("topsecretkey-0123456789").toString("base64");
    const sig = signStandardWebhook({ secretBase64: secret, id: "msg_1", timestamp: 1_700_000_000, body: '{"a":1}' });
    const expected = crypto
      .createHmac("sha256", Buffer.from(secret, "base64"))
      .update('msg_1.1700000000.{"a":1}')
      .digest("base64");
    expect(sig).toBe(`v1,${expected}`);
  });
});

describe("S6 readBodyWithLimit", () => {
  const streamOf = (chunks: string[]) =>
    new ReadableStream<Uint8Array>({
      start(controller) {
        for (const c of chunks) controller.enqueue(new TextEncoder().encode(c));
        controller.close();
      }
    });

  it("returns the text when under the limit", async () => {
    await expect(readBodyWithLimit(streamOf(["he", "llo"]), 10)).resolves.toEqual({ ok: true, text: "hello" });
  });

  it("fails without buffering the whole body once the limit is exceeded", async () => {
    let pulled = 0;
    const s = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1;
        controller.enqueue(new Uint8Array(1024));
        if (pulled > 1000) controller.close();
      }
    });
    const res = await readBodyWithLimit(s, 4096);
    expect(res.ok).toBe(false);
    expect(pulled).toBeLessThan(20);
  });

  it("handles null body", async () => {
    await expect(readBodyWithLimit(null, 10)).resolves.toEqual({ ok: true, text: "" });
  });
});

describe("S7 sanitizeTargetForLog", () => {
  it("drops query, fragment and userinfo", () => {
    expect(sanitizeTargetForLog("https://u:p@api.example.com:8443/v1/x?api_key=SECRET#f")).toBe(
      "https://api.example.com:8443/v1/x"
    );
  });

  it("returns a placeholder for unparsable input", () => {
    expect(sanitizeTargetForLog("%%%")).toBe("[invalid-url]");
  });
});

describe("S8 substituteTemplate", () => {
  const values = { "credential.apiKey": "k\r\nInjected: 1", "var.name": "a b/c?d=e&f" };

  it("rejects CR/LF in header surface", () => {
    const res = substituteTemplate("Bearer {{credential.apiKey}}", "header", values);
    expect(res.ok).toBe(false);
  });

  it("escapes path and query surfaces", () => {
    const path = substituteTemplate("/items/{{var.name}}", "path", values);
    expect(path).toEqual({ ok: true, text: "/items/a%20b%2Fc%3Fd%3De%26f" });
    const query = substituteTemplate("q={{var.name}}", "query", values);
    expect(query).toEqual({ ok: true, text: "q=a+b%2Fc%3Fd%3De%26f" });
  });

  it("json surface encodes as a JSON string body fragment", () => {
    const res = substituteTemplate('{"v":"{{var.name}}"}', "json", { "var.name": 'x"y\n' });
    expect(res).toEqual({ ok: true, text: '{"v":"x\\"y\\n"}' });
  });

  it("unknown placeholders resolve to an error, not an empty string", () => {
    expect(substituteTemplate("{{var.missing}}", "header", {}).ok).toBe(false);
  });
});

describe("S10 createSlidingWindowLimiter", () => {
  it("allows up to max hits in the window then blocks with retryAfter", () => {
    let now = 1_000_000;
    const limiter = createSlidingWindowLimiter({ max: 3, windowMs: 60_000, now: () => now });
    expect(limiter.hit("ip1").allowed).toBe(true);
    expect(limiter.hit("ip1").allowed).toBe(true);
    expect(limiter.hit("ip1").allowed).toBe(true);
    const blocked = limiter.hit("ip1");
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);
    expect(limiter.hit("ip2").allowed).toBe(true);
    now += 61_000;
    expect(limiter.hit("ip1").allowed).toBe(true);
  });
});
