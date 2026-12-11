import { TApprovalPolicySecretEnvironmentDALFactory } from "@app/services/approval-policy/approval-policy-dal";
import { ApprovalPolicyType } from "@app/services/approval-policy/approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "@app/services/approval-policy/approval-policy-service";
import { envBoundPolicyServiceFactory } from "@app/services/approval-policy/env-bound-policy-service";

import { TSecretChangeCePolicyConstraints } from "./secret-change-ce-types";

type TDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    "create" | "list" | "getById" | "updateById" | "deleteById"
  >;
  approvalPolicySecretEnvironmentDAL: Pick<TApprovalPolicySecretEnvironmentDALFactory, "create" | "delete" | "find">;
  projectEnvDAL: { find: (filter: { projectId: string }) => Promise<{ id: string; slug: string }[]> };
};

export type TSecretChangeCePolicyAdminService = ReturnType<typeof secretChangeCePolicyAdminServiceFactory>;

export const secretChangeCePolicyAdminServiceFactory = (dep: TDep) => {
  const { createPolicy, listPolicies, updatePolicy, deletePolicy } =
    envBoundPolicyServiceFactory<TSecretChangeCePolicyConstraints>(ApprovalPolicyType.CeSecretChange, dep);
  return { createPolicy, listPolicies, updatePolicy, deletePolicy };
};
