import { describe, expect, it } from "vitest";

import { resolvePamPolicyForAccount, validatePamCeAccessConstraints } from "./pam-ce-approval-fns";

const policy = (id: string, targetType: string, targetId: string) => ({
  id,
  conditions: { version: 1, conditions: { targetType, targetId } }
});

describe("resolvePamPolicyForAccount", () => {
  const target = { accountId: "acc", resourceId: "res" };

  it("prefers the account's own policy over its resource's", () => {
    const policies = [policy("r", "resource", "res"), policy("a", "account", "acc")];
    expect(resolvePamPolicyForAccount(policies, target)?.id).toBe("a");
  });

  it("falls back to the resource policy and ignores other targets", () => {
    expect(resolvePamPolicyForAccount([policy("r", "resource", "res")], target)?.id).toBe("r");
    expect(resolvePamPolicyForAccount([policy("o", "account", "other")], target)).toBeNull();
    expect(resolvePamPolicyForAccount([{ conditions: null }], target)).toBeNull();
  });
});

describe("validatePamCeAccessConstraints", () => {
  const requestData = { accountId: "a", ttlMinutes: 120 };

  it("refuses a request longer than the policy allows", () => {
    expect(
      validatePamCeAccessConstraints({ allowedSelfApprovals: false, maxTtlMinutes: 60 }, requestData)
    ).toMatchObject({
      valid: false
    });
  });

  it("accepts any length when the policy sets no limit", () => {
    expect(
      validatePamCeAccessConstraints({ allowedSelfApprovals: false, maxTtlMinutes: null }, requestData).valid
    ).toBe(true);
  });
});
