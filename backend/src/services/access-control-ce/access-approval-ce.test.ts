import { describe, expect, it } from "vitest";

import {
  evaluateApprovalReview,
  matchMostSpecificApprovalPolicy
} from "./access-approval-ce-fns";

describe("access-approval-ce-fns (Stage 2 Approval Workflows TDD)", () => {
  it("matches the most specific active policy by secretPath and respects bypassForMachineIdentities", () => {
    const policies = [
      {
        id: "p-root",
        policyType: "secret_change" as const,
        envSlug: "prod",
        secretPath: "/",
        enforcementLevel: "soft" as const,
        bypassForMachineIdentities: false,
        isActive: true
      },
      {
        id: "p-payments",
        policyType: "secret_change" as const,
        envSlug: "prod",
        secretPath: "/payments",
        enforcementLevel: "hard" as const,
        bypassForMachineIdentities: true,
        isActive: true
      }
    ];

    const matchedUser = matchMostSpecificApprovalPolicy({
      policies,
      policyType: "secret_change",
      envSlug: "prod",
      secretPath: "/payments/stripe",
      actorType: "user"
    });
    expect(matchedUser?.id).toBe("p-payments");

    const matchedIdentity = matchMostSpecificApprovalPolicy({
      policies,
      policyType: "secret_change",
      envSlug: "prod",
      secretPath: "/payments/stripe",
      actorType: "identity"
    });
    expect(matchedIdentity).toBeNull();
  });

  it("blocks self-approval when allowSelfApproval is false and transitions to approved at threshold", () => {
    expect(() =>
      evaluateApprovalReview({
        policy: { approverUserIds: ["u1", "u2"], approvalsRequired: 2, allowSelfApproval: false },
        requesterId: "u1",
        reviewerUserId: "u1",
        existingReviews: [],
        decision: "approved"
      })
    ).toThrow(/self-approval/i);

    const r1 = evaluateApprovalReview({
      policy: { approverUserIds: ["u2", "u3"], approvalsRequired: 2, allowSelfApproval: false },
      requesterId: "u1",
      reviewerUserId: "u2",
      existingReviews: [],
      decision: "approved"
    });
    expect(r1.nextStatus).toBe("open");

    const r2 = evaluateApprovalReview({
      policy: { approverUserIds: ["u2", "u3"], approvalsRequired: 2, allowSelfApproval: false },
      requesterId: "u1",
      reviewerUserId: "u3",
      existingReviews: [{ reviewerUserId: "u2", decision: "approved" }],
      decision: "approved"
    });
    expect(r2.nextStatus).toBe("approved");
  });

  it("rejects duplicate reviewer and non-approver", () => {
    expect(() =>
      evaluateApprovalReview({
        policy: { approverUserIds: ["u2"], approvalsRequired: 1, allowSelfApproval: false },
        requesterId: "u1",
        reviewerUserId: "u9",
        existingReviews: [],
        decision: "approved"
      })
    ).toThrow(/not an authorized approver/i);

    expect(() =>
      evaluateApprovalReview({
        policy: { approverUserIds: ["u2"], approvalsRequired: 2, allowSelfApproval: false },
        requesterId: "u1",
        reviewerUserId: "u2",
        existingReviews: [{ reviewerUserId: "u2", decision: "approved" }],
        decision: "approved"
      })
    ).toThrow(/already reviewed/i);
  });
});
