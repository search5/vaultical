import { BadRequestError, ConflictError, ForbiddenRequestError } from "@app/lib/errors";

export type TCeApprovalPolicyType = "secret_access" | "secret_change";
export type TCeApprovalEnforcementLevel = "hard" | "soft";
export type TCeApprovalRequestStatus = "open" | "approved" | "rejected" | "merged" | "expired";
export type TCeApprovalDecision = "approved" | "rejected";

const normalizePath = (p: string) => {
  const trimmed = p.trim();
  if (!trimmed || trimmed === "/") return "/";
  return trimmed.startsWith("/") ? trimmed.replace(/\/+$/, "") : `/${trimmed.replace(/\/+$/, "")}`;
};

const pathMatchesPrefix = (targetPath: string, policyPath: string) => {
  const target = normalizePath(targetPath);
  const policy = normalizePath(policyPath);
  if (policy === "/") return true;
  return target === policy || target.startsWith(`${policy}/`);
};

export const matchMostSpecificApprovalPolicy = <
  T extends {
    id: string;
    policyType: TCeApprovalPolicyType;
    envSlug: string;
    secretPath: string;
    bypassForMachineIdentities: boolean;
    isActive: boolean;
  }
>({
  policies,
  policyType,
  envSlug,
  secretPath,
  actorType
}: {
  policies: T[];
  policyType: TCeApprovalPolicyType;
  envSlug: string;
  secretPath: string;
  actorType: "user" | "identity";
}): T | null => {
  const candidates = policies
    .filter(
      (p) =>
        p.isActive &&
        p.policyType === policyType &&
        p.envSlug === envSlug &&
        pathMatchesPrefix(secretPath, p.secretPath)
    )
    .sort((a, b) => normalizePath(b.secretPath).length - normalizePath(a.secretPath).length);

  const matched = candidates[0] ?? null;
  if (!matched) return null;
  if (actorType === "identity" && matched.bypassForMachineIdentities) {
    return null;
  }
  return matched;
};

export const evaluateApprovalReview = ({
  policy,
  requesterId,
  reviewerUserId,
  existingReviews,
  decision,
  isInApproverGroup = false
}: {
  policy: {
    approverUserIds: string[];
    approvalsRequired: number;
    allowSelfApproval: boolean;
  };
  requesterId: string;
  reviewerUserId: string;
  existingReviews: Array<{ reviewerUserId: string; decision: TCeApprovalDecision }>;
  decision: TCeApprovalDecision;
  isInApproverGroup?: boolean;
}): { nextStatus: TCeApprovalRequestStatus; approvalCount: number } => {
  const isListedApprover =
    policy.approverUserIds.includes(reviewerUserId) || isInApproverGroup;
  if (!isListedApprover) {
    throw new ForbiddenRequestError({
      message: "You are not an authorized approver for this policy."
    });
  }

  if (!policy.allowSelfApproval && requesterId === reviewerUserId) {
    throw new ForbiddenRequestError({
      message: "Self-approval is disabled by this approval policy."
    });
  }

  if (existingReviews.some((r) => r.reviewerUserId === reviewerUserId)) {
    throw new ConflictError({
      message: "You have already reviewed this approval request."
    });
  }

  if (decision === "rejected") {
    return { nextStatus: "rejected", approvalCount: 0 };
  }

  const approvalCount =
    existingReviews.filter((r) => r.decision === "approved").length + 1;
  const required = Math.max(1, policy.approvalsRequired);
  if (approvalCount < required) {
    return { nextStatus: "open", approvalCount };
  }
  return { nextStatus: "approved", approvalCount };
};

export const assertRequestReviewable = (
  status: TCeApprovalRequestStatus,
  expiresAt: Date | null,
  now = new Date()
) => {
  if (status !== "open") {
    throw new BadRequestError({
      message: `Approval request is already '${status}' and cannot be reviewed.`
    });
  }
  if (expiresAt && new Date(expiresAt).getTime() <= now.getTime()) {
    throw new BadRequestError({ message: "Approval request has expired." });
  }
};
