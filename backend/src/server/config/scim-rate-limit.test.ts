import { describe, expect, it } from "vitest";

import { CE_SCIM_RATE_LIMIT_PER_MINUTE, scimLimit, scimRateLimitKey } from "./rateLimiter";

describe("scim rate limit", () => {
  it("allows 600 requests per minute, above the ordinary write limit, for IdP bulk syncs", () => {
    expect(CE_SCIM_RATE_LIMIT_PER_MINUTE).toBe(600);
    expect(scimLimit.max).toBe(600);
    expect(scimLimit.timeWindow).toBe(60 * 1000);
  });

  it("keys by the Bearer token, never storing the raw token", () => {
    const key = scimRateLimitKey({ headers: { authorization: "Bearer scim_ce_secret" }, realIp: "1.2.3.4" });
    expect(key).toMatch(/^scim:[0-9a-f]{32}$/);
    expect(key).not.toContain("secret");
    expect(scimRateLimitKey({ headers: { authorization: "Bearer scim_ce_secret" }, realIp: "9.9.9.9" })).toBe(key);
    expect(scimRateLimitKey({ headers: { authorization: "Bearer other" }, realIp: "1.2.3.4" })).not.toBe(key);
  });

  it("falls back to the client address when there is no Bearer token", () => {
    expect(scimRateLimitKey({ headers: {}, realIp: "1.2.3.4" })).toBe("1.2.3.4");
    expect(scimRateLimitKey({ headers: { authorization: "Basic abc" }, realIp: "1.2.3.4" })).toBe("1.2.3.4");
  });
});
