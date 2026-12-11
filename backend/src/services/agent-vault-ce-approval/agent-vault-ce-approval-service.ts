import { ForbiddenRequestError } from "@app/lib/errors";
import {
  ApprovalPolicyScope,
  ApprovalPolicyType,
  ApprovalRequestGrantStatus,
  EnforcementLevel
} from "@app/services/approval-policy/approval-policy-enums";
import { TApprovalPolicyServiceFactory } from "@app/services/approval-policy/approval-policy-service";
import {
  ApprovalPolicyStep,
  PolicyBypasser,
  TApprovalActorContext
} from "@app/services/approval-policy/approval-policy-types";
import {
  TApprovalRequestDALFactory,
  TApprovalRequestGrantsDALFactory
} from "@app/services/approval-policy/approval-request-dal";

import {
  TAvCeApprovalConditions,
  TAvCeApprovalConstraints,
  TAvCeApprovalRequestData
} from "./agent-vault-ce-approval-types";

type TDep = {
  approvalPolicyService: Pick<
    TApprovalPolicyServiceFactory,
    "create" | "list" | "getById" | "updateById" | "deleteById" | "matchPolicy" | "createRequestFromPolicy"
  >;
  approvalRequestGrantsDAL: Pick<TApprovalRequestGrantsDALFactory, "transaction" | "find" | "updateById">;
  approvalRequestDAL: Pick<TApprovalRequestDALFactory, "findById">;
};

export type TAvCeApprovalService = ReturnType<typeof avCeApprovalServiceFactory>;

export const avCeApprovalServiceFactory = ({
  approvalPolicyService,
  approvalRequestGrantsDAL,
  approvalRequestDAL
}: TDep) => {
  const policyType = ApprovalPolicyType.CeAgentVaultRequest;

  const createPolicy = async ({
    actor,
    projectId,
    name,
    hookId,
    steps,
    constraints,
    enforcementLevel,
    bypassers
  }: {
    actor: TApprovalActorContext;
    projectId: string;
    name: string;
    hookId: TAvCeApprovalConditions["hookId"];
    steps: ApprovalPolicyStep[];
    constraints: TAvCeApprovalConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) =>
    approvalPolicyService.create(
      policyType,
      {
        scope: ApprovalPolicyScope.Project,
        scopeId: projectId,
        name,
        conditions: { hookId },
        constraints,
        steps,
        enforcementLevel,
        bypassers
      },
      actor
    );

  const listPolicies = async ({ actor, projectId }: { actor: TApprovalActorContext; projectId: string }) =>
    approvalPolicyService.list(policyType, ApprovalPolicyScope.Project, projectId, actor);

  const updatePolicy = async ({
    actor,
    policyId,
    ...changes
  }: {
    actor: TApprovalActorContext;
    policyId: string;
    name?: string;
    steps?: ApprovalPolicyStep[];
    constraints?: TAvCeApprovalConstraints;
    enforcementLevel?: EnforcementLevel;
    bypassers?: PolicyBypasser[];
  }) => approvalPolicyService.updateById(policyId, changes, actor, policyType);

  const deletePolicy = async ({ actor, policyId }: { actor: TApprovalActorContext; policyId: string }) =>
    approvalPolicyService.deleteById(policyId, actor, policyType);

  const requestApproval = async ({
    orgId,
    projectId,
    session,
    request
  }: {
    orgId: string;
    projectId: string;
    session: { actorType: string; actorId: string; name: string; email: string };
    request: TAvCeApprovalRequestData;
  }) => {
    const policy = await approvalPolicyService.matchPolicy(policyType, projectId, { hookId: request.hookId } as never);
    if (!policy) {
      throw new ForbiddenRequestError({
        message:
          "No approval policy governs this approval hook, so the request cannot be approved. Ask a project admin to create one."
      });
    }

    const isUser = session.actorType === "user";
    const { request: created, notifyApprovers } = await approvalPolicyService.createRequestFromPolicy({
      projectId,
      organizationId: orgId,
      policy,
      requestData: request,
      justification: `${request.method} ${request.target}`,
      expiresAt: null,
      requesterUserId: isUser ? session.actorId : undefined,
      machineIdentityId: isUser ? undefined : session.actorId,
      requesterName: session.name,
      requesterEmail: session.email
    } as never);
    await notifyApprovers();
    return { requestId: created.id };
  };

  const consumeGrant = async ({
    projectId,
    requestId,
    fingerprint
  }: {
    projectId: string;
    requestId: string;
    fingerprint: string;
  }) =>
    approvalRequestGrantsDAL.transaction(async (tx) => {
      const grants = await approvalRequestGrantsDAL.find(
        {
          type: policyType,
          status: ApprovalRequestGrantStatus.Active,
          projectId,
          requestId,
          revokedAt: null
        },
        { tx }
      );
      const now = new Date();
      const grant = grants.find(
        (candidate) =>
          (!candidate.expiresAt || new Date(candidate.expiresAt) > now) &&
          (candidate.attributes as { fingerprint?: string } | null)?.fingerprint === fingerprint
      );
      if (!grant) return false;
      await approvalRequestGrantsDAL.updateById(
        grant.id,
        {
          status: ApprovalRequestGrantStatus.Revoked,
          revokedAt: now,
          revocationReason: "Used by the approved request"
        },
        tx
      );
      return true;
    });

  const getRequestStatus = async ({ projectId, requestId }: { projectId: string; requestId: string }) => {
    const request = await approvalRequestDAL.findById(requestId);
    if (!request || request.projectId !== projectId) return null;
    return { status: request.status };
  };

  return { createPolicy, listPolicies, updatePolicy, deletePolicy, requestApproval, consumeGrant, getRequestStatus };
};
