import { TProjectPermissionService } from "@app/domains/platform/projects/ce/module";
import { ActorType } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";
import { ms } from "@app/lib/ms";
import { TUserDALFactory } from "@app/services/user/user-dal";

import { TApprovalPolicySecretEnvironmentDALFactory } from "../approval-policy-dal";
import { ApprovalPolicyType } from "../approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "../approval-policy-service";
import { TApprovalActorContext } from "../approval-policy-types";
import { envBoundPolicyServiceFactory } from "../env-bound-policy-service";
import { validateSecretAccessConstraints } from "./secret-access-policy-fns";
import { TSecretAccessPolicyConstraints } from "./secret-access-policy-types";

type TProjectEnvLookup = {
  find: (filter: { projectId: string }) => Promise<{ id: string; slug: string }[]>;
};

type TSecretAccessCeServiceDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    "create" | "list" | "getById" | "updateById" | "deleteById" | "matchPolicy" | "createRequestFromPolicy"
  >;
  approvalPolicySecretEnvironmentDAL: Pick<TApprovalPolicySecretEnvironmentDALFactory, "create" | "delete" | "find">;
  projectEnvDAL: TProjectEnvLookup;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  userDAL: Pick<TUserDALFactory, "findById">;
};

export type TSecretAccessCeServiceFactory = ReturnType<typeof secretAccessCeServiceFactory>;

export const secretAccessCeServiceFactory = ({
  approvalPolicyService,
  approvalPolicySecretEnvironmentDAL,
  projectEnvDAL,
  projectPermissionService,
  userDAL
}: TSecretAccessCeServiceDep) => {
  const {
    resolveEnvironments: $resolveEnvironments,
    createPolicy,
    listPolicies,
    updatePolicy,
    deletePolicy
  } = envBoundPolicyServiceFactory<TSecretAccessPolicyConstraints>(ApprovalPolicyType.SecretAccess, {
    approvalPolicyService,
    approvalPolicySecretEnvironmentDAL,
    projectEnvDAL
  });

  const createRequest = async ({
    actor,
    projectId,
    environment,
    secretPath,
    permissions,
    isTemporary,
    temporaryRange,
    justification
  }: {
    actor: TApprovalActorContext;
    projectId: string;
    environment: string;
    secretPath: string;
    permissions: unknown;
    isTemporary: boolean;
    temporaryRange?: string | null;
    justification?: string | null;
  }) => {
    if (actor.type !== ActorType.USER) {
      throw new BadRequestError({ message: "Only users can request secret access" });
    }
    await projectPermissionService.getProjectPermission({ actor, projectId });

    const [env] = await $resolveEnvironments(projectId, [environment]);

    const policy = await approvalPolicyService.matchPolicy(ApprovalPolicyType.SecretAccess, projectId, {
      envId: env.id,
      secretPath,
      permissions,
      isTemporary
    });
    if (!policy) {
      throw new ForbiddenRequestError({
        message: "No policy governs this environment and secret path, so you can access it without a request"
      });
    }

    const { constraints } = policy.constraints as { constraints: TSecretAccessPolicyConstraints };
    if (constraints.requireJustification && !justification?.trim()) {
      throw new BadRequestError({ message: "This policy requires a justification for access requests" });
    }

    const requestData = { permissions, isTemporary, temporaryRange: temporaryRange ?? null };
    const validation = validateSecretAccessConstraints(constraints, requestData);
    if (!validation.valid) {
      throw new BadRequestError({ message: `Policy constraints not met: ${validation.errors?.join("; ")}` });
    }

    const user = await userDAL.findById(actor.id);
    if (!user) throw new BadRequestError({ message: "Requester not found" });

    const { request, notifyApprovers } = await approvalPolicyService.createRequestFromPolicy({
      projectId,
      organizationId: policy.organizationId,
      policy,
      requestData,
      justification: justification ?? null,
      expiresAt: constraints.requestExpirationTime
        ? new Date(Date.now() + ms(constraints.requestExpirationTime))
        : null,
      requesterUserId: actor.id,
      requesterName: [user.firstName, user.lastName].filter(Boolean).join(" ") || user.username,
      requesterEmail: user.email ?? user.username
    });
    await notifyApprovers();

    return { request };
  };

  return { createPolicy, listPolicies, updatePolicy, deletePolicy, createRequest };
};
