import { describe, expect, it } from "vitest";

import { computeRequestFingerprint, findPolicyForHook } from "./agent-vault-ce-approval-fns";

const base = { sessionId: "s", credentialId: "c", method: "post", url: "https://api.example.com/x", body: "{}" };

describe("computeRequestFingerprint", () => {
  it("is stable and ignores the method's case", () => {
    expect(computeRequestFingerprint(base)).toBe(computeRequestFingerprint({ ...base, method: "POST" }));
    expect(computeRequestFingerprint(base)).toHaveLength(64);
  });

  it("changes when the body, target or session changes", () => {
    const original = computeRequestFingerprint(base);
    expect(computeRequestFingerprint({ ...base, body: '{"a":1}' })).not.toBe(original);
    expect(computeRequestFingerprint({ ...base, url: "https://api.example.com/y" })).not.toBe(original);
    expect(computeRequestFingerprint({ ...base, sessionId: "other" })).not.toBe(original);
  });
});

describe("findPolicyForHook", () => {
  it("picks the policy bound to the hook", () => {
    const policies = [
      { id: "a", conditions: { version: 1, conditions: { hookId: "h1" } } },
      { id: "b", conditions: { version: 1, conditions: { hookId: "h2" } } }
    ];
    expect(findPolicyForHook(policies, "h2")?.id).toBe("b");
    expect(findPolicyForHook(policies, "none")).toBeNull();
    expect(findPolicyForHook([{ conditions: null }], "h1")).toBeNull();
  });
});
