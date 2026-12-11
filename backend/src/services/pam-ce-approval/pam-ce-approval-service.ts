import { ActorType } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";
import {
  ApprovalPolicyScope,
  ApprovalPolicyType,
  EnforcementLevel
} from "@app/services/approval-policy/approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "@app/services/approval-policy/approval-policy-service";
import {
  ApprovalPolicyStep,
  PolicyBypasser,
  TApprovalActorContext
} from "@app/services/approval-policy/approval-policy-types";

import { TPamCeAccessConditions, TPamCeAccessPolicyConstraints } from "./pam-ce-approval-types";

type TAccount = { id: string; name: string; resourceId: string; maxSessionTtlMinutes: number };

type TDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    | "create"
    | "list"
    | "listRequests"
    | "getById"
    | "updateById"
    | "deleteById"
    | "matchPolicy"
    | "createRequestFromPolicy"
  >;
  resolveProjectId: (orgId: string, actorId?: string) => Promise<string>;
  findAccount: (orgId: string, accountId: string) => Promise<TAccount | null | undefined>;
  findUser: (
    userId: string
  ) => Promise<
    { firstName?: string | null; lastName?: string | null; username: string; email?: string | null } | undefined
  >;
  canAccess: (
    projectId: string,
    userId: string,
    inputs: { accountId: string; resourceId: string }
  ) => Promise<{ requestId?: string | null; expiresAt?: Date | null } | null>;
};

export type TPamCeApprovalService = ReturnType<typeof pamCeApprovalServiceFactory>;

export const pamCeApprovalServiceFactory = ({
  approvalPolicyService,
  resolveProjectId,
  findAccount,
  findUser,
  canAccess
}: TDep) => {
  const policyType = ApprovalPolicyType.CePamAccess;

  const createPolicy = async ({
    actor,
    name,
    targetType,
    targetId,
    steps,
    constraints,
    enforcementLevel,
    bypassers
  }: {
    actor: TApprovalActorContext;
    name: string;
    targetType: TPamCeAccessConditions["targetType"];
    targetId: string;
    steps: ApprovalPolicyStep[];
    constraints: TPamCeAccessPolicyConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => {
    const projectId = await resolveProjectId(actor.orgId, actor.id);
    return approvalPolicyService.create(
      policyType,
      {
        scope: ApprovalPolicyScope.Project,
        scopeId: projectId,
        name,
        conditions: { targetType, targetId },
        constraints,
        steps,
        enforcementLevel,
        bypassers
      },
      actor
    );
  };

  const listPolicies = async ({ actor }: { actor: TApprovalActorContext }) => {
    const projectId = await resolveProjectId(actor.orgId, actor.id);
    return approvalPolicyService.list(policyType, ApprovalPolicyScope.Project, projectId, actor);
  };

  const listRequests = async ({ actor }: { actor: TApprovalActorContext }) => {
    const projectId = await resolveProjectId(actor.orgId, actor.id);
    return approvalPolicyService.listRequests(policyType, ApprovalPolicyScope.Project, projectId, actor);
  };

  const updatePolicy = async ({
    actor,
    policyId,
    ...changes
  }: {
    actor: TApprovalActorContext;
    policyId: string;
    name?: string;
    steps?: ApprovalPolicyStep[];
    constraints?: TPamCeAccessPolicyConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => approvalPolicyService.updateById(policyId, changes, actor, policyType);

  const deletePolicy = async ({ actor, policyId }: { actor: TApprovalActorContext; policyId: string }) =>
    approvalPolicyService.deleteById(policyId, actor, policyType);

  const createRequest = async ({
    actor,
    accountId,
    ttlMinutes,
    justification
  }: {
    actor: TApprovalActorContext;
    accountId: string;
    ttlMinutes: number;
    justification?: string | null;
  }) => {
    if (actor.type !== ActorType.USER) {
      throw new BadRequestError({ message: "Only users can request PAM access" });
    }
    const account = await findAccount(actor.orgId, accountId);
    if (!account) throw new NotFoundError({ message: `PAM account '${accountId}' not found.` });

    const projectId = await resolveProjectId(actor.orgId, actor.id);
    const policy = await approvalPolicyService.matchPolicy(policyType, projectId, {
      accountId: account.id,
      resourceId: account.resourceId
    } as never);
    if (!policy) {
      throw new ForbiddenRequestError({
        message: "No approval policy governs this PAM account. Ask an administrator to create one."
      });
    }

    const user = await findUser(actor.id);
    if (!user) throw new BadRequestError({ message: "Requester not found" });

    const requestData = {
      accountId: account.id,
      ttlMinutes: Math.min(Math.max(1, ttlMinutes), account.maxSessionTtlMinutes)
    };
    const { request, notifyApprovers } = await approvalPolicyService.createRequestFromPolicy({
      projectId,
      organizationId: policy.organizationId,
      policy,
      requestData,
      justification: justification ?? null,
      expiresAt: null,
      requesterUserId: actor.id,
      requesterName: [user.firstName, user.lastName].filter(Boolean).join(" ") || user.username,
      requesterEmail: user.email ?? user.username
    } as never);
    await notifyApprovers();
    return {
      request,
      audit: {
        accountId: account.id,
        accountName: account.name,
        ttlMinutes: requestData.ttlMinutes,
        requesterName: [user.firstName, user.lastName].filter(Boolean).join(" ") || user.username,
        requesterEmail: user.email ?? user.username
      }
    };
  };

  const findActiveGrant = async ({
    orgId,
    userId,
    accountId
  }: {
    orgId: string;
    userId: string;
    accountId: string;
  }) => {
    const account = await findAccount(orgId, accountId);
    if (!account) return null;
    const projectId = await resolveProjectId(orgId);
    const grant = await canAccess(projectId, userId, { accountId, resourceId: account.resourceId });
    return grant ? { requestId: grant.requestId ?? null, expiresAt: grant.expiresAt ?? null } : null;
  };

  return { createPolicy, listPolicies, listRequests, updatePolicy, deletePolicy, createRequest, findActiveGrant };
};
