import {
  TPamCeAccessConditions,
  TPamCeAccessPolicyConstraints,
  TPamCeAccessRequestData
} from "./pam-ce-approval-types";

type TCandidatePolicy = { conditions?: unknown };

const readTarget = (policy: TCandidatePolicy): TPamCeAccessConditions | null => {
  const target = (policy.conditions as { conditions?: Partial<TPamCeAccessConditions> } | null | undefined)?.conditions;
  if (!target?.targetId || (target.targetType !== "account" && target.targetType !== "resource")) return null;
  return { targetType: target.targetType, targetId: target.targetId };
};

// A policy on the account itself outranks one on the resource the account belongs to.
export const resolvePamPolicyForAccount = <P extends TCandidatePolicy>(
  policies: P[],
  { accountId, resourceId }: { accountId: string; resourceId: string }
): P | null => {
  const forAccount = policies.find((policy) => {
    const target = readTarget(policy);
    return target?.targetType === "account" && target.targetId === accountId;
  });
  if (forAccount) return forAccount;
  return (
    policies.find((policy) => {
      const target = readTarget(policy);
      return target?.targetType === "resource" && target.targetId === resourceId;
    }) ?? null
  );
};

export const validatePamCeAccessConstraints = (
  constraints: TPamCeAccessPolicyConstraints,
  requestData: TPamCeAccessRequestData
) => {
  if (constraints.maxTtlMinutes !== null && requestData.ttlMinutes > constraints.maxTtlMinutes) {
    return {
      valid: false,
      errors: [
        `The requested access lasts ${requestData.ttlMinutes} minutes; this policy allows at most ${constraints.maxTtlMinutes}`
      ]
    };
  }
  return { valid: true };
};
