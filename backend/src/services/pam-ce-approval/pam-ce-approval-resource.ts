import { Knex } from "knex";

import { ApplicationApprovalPolicyPermissionActions } from "@app/domains/certificates/cert-manager/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { NotFoundError } from "@app/lib/errors";
import { TApprovalPolicyDALFactory } from "@app/services/approval-policy/approval-policy-dal";
import { ApprovalPolicyType, ApprovalRequestGrantStatus } from "@app/services/approval-policy/approval-policy-enums";
import {
  TApprovalActorContext,
  TApprovalRequest,
  TApprovalResource
} from "@app/services/approval-policy/approval-policy-types";
import { TApprovalRequestGrantsDALFactory } from "@app/services/approval-policy/approval-request-dal";

import { resolvePamPolicyForAccount, validatePamCeAccessConstraints } from "./pam-ce-approval-fns";
import {
  PamCeAccessConstraintsSchema,
  PamCeAccessRequestDataSchema,
  TPamCeAccessPolicyConstraints,
  TPamCeAccessPolicyInputs
} from "./pam-ce-approval-types";

type TDep = {
  approvalPolicyDAL: Pick<TApprovalPolicyDALFactory, "find" | "findStepsByPolicyId" | "findBypassersByPolicyId">;
  approvalRequestGrantsDAL: Pick<TApprovalRequestGrantsDALFactory, "find" | "create">;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
};

const POLICY_ACTION_TO_ORG_ACTION: Record<ApplicationApprovalPolicyPermissionActions, OrgPermissionActions> = {
  [ApplicationApprovalPolicyPermissionActions.Read]: OrgPermissionActions.Read,
  [ApplicationApprovalPolicyPermissionActions.Create]: OrgPermissionActions.Edit,
  [ApplicationApprovalPolicyPermissionActions.Edit]: OrgPermissionActions.Edit,
  [ApplicationApprovalPolicyPermissionActions.Delete]: OrgPermissionActions.Edit
};

// PAM has no project a user creates, so the shared module's project membership checks don't fit: PAM access is
// governed by the organization's permissions, and approvers are any organization members.
export const pamCeApprovalResourceFactory = ({
  approvalPolicyDAL,
  approvalRequestGrantsDAL,
  orgPermissionService
}: TDep): TApprovalResource =>
  ({
    matchPolicy: async (projectId: string, inputs: TPamCeAccessPolicyInputs) => {
      const policies = await approvalPolicyDAL.find({ projectId, type: ApprovalPolicyType.CePamAccess });
      const policy = resolvePamPolicyForAccount(policies, inputs);
      if (!policy) return null;

      const [steps, bypassers] = await Promise.all([
        approvalPolicyDAL.findStepsByPolicyId(policy.id),
        approvalPolicyDAL.findBypassersByPolicyId(policy.id)
      ]);
      return { ...policy, steps, bypassers };
    },

    canAccess: async (projectId: string, actorId: string, inputs: TPamCeAccessPolicyInputs) => {
      const grants = await approvalRequestGrantsDAL.find({
        granteeUserId: actorId,
        type: ApprovalPolicyType.CePamAccess,
        status: ApprovalRequestGrantStatus.Active,
        projectId,
        revokedAt: null
      });
      const now = new Date();
      return (
        grants.find(
          (grant) =>
            (!grant.expiresAt || new Date(grant.expiresAt) > now) &&
            (grant.attributes as { accountId?: string } | null)?.accountId === inputs.accountId
        ) ?? null
      );
    },

    validateConstraints: (policy: { constraints: unknown }, requestData: unknown) =>
      validatePamCeAccessConstraints(
        PamCeAccessConstraintsSchema.parse((policy.constraints as { constraints: unknown }).constraints),
        PamCeAccessRequestDataSchema.parse(requestData)
      ),

    postApprovalTxRoutine: async (request: TApprovalRequest, tx: Knex, breakGlass?: { bypassReason: string }) => {
      if (!request.requesterId) {
        throw new NotFoundError({ message: "The user who created this access request no longer exists" });
      }
      const { accountId, ttlMinutes } = PamCeAccessRequestDataSchema.parse(
        (request.requestData as { requestData: unknown }).requestData
      );
      const grant = await approvalRequestGrantsDAL.create(
        {
          projectId: request.projectId,
          requestId: request.id,
          granteeUserId: request.requesterId,
          status: ApprovalRequestGrantStatus.Active,
          type: ApprovalPolicyType.CePamAccess,
          attributes: { accountId },
          expiresAt: new Date(Date.now() + ttlMinutes * 60_000),
          isBreakGlass: Boolean(breakGlass),
          bypassReason: breakGlass?.bypassReason ?? null
        },
        tx
      );
      return { grantId: grant.id };
    },

    matchesInputs: (payload: unknown, inputs: unknown) =>
      (payload as { accountId?: string } | null)?.accountId === (inputs as TPamCeAccessPolicyInputs).accountId,

    assertCanManagePolicy: async ({
      actor,
      action
    }: {
      actor: unknown;
      action: ApplicationApprovalPolicyPermissionActions;
    }) => {
      const permission = await orgPermissionService.getOrgPermission({ actor: actor as TApprovalActorContext });
      permission.assert({ action: POLICY_ACTION_TO_ORG_ACTION[action], subject: OrgPermissionSubjects.Settings });
    },

    verifyPolicyActors: async () => {},

    canReadScope: async ({ actor }: { actor: unknown }) => {
      const permission = await orgPermissionService.getOrgPermission({ actor: actor as TApprovalActorContext });
      return permission.can({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member });
    },

    assertCanCreateRequest: async ({ actor }: { actor: unknown }) => {
      const permission = await orgPermissionService.getOrgPermission({ actor: actor as TApprovalActorContext });
      permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member });
    }
  }) as unknown as TApprovalResource;

export type TPamCeApprovalPolicyConstraintsInput = TPamCeAccessPolicyConstraints;
