import { Knex } from "knex";

import { ApplicationApprovalPolicyPermissionActions } from "@app/domains/certificates/cert-manager/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { TApprovalPolicyDALFactory } from "@app/services/approval-policy/approval-policy-dal";
import { ApprovalPolicyType, ApprovalRequestGrantStatus } from "@app/services/approval-policy/approval-policy-enums";
import {
  TApprovalActorContext,
  TApprovalRequest,
  TApprovalResource
} from "@app/services/approval-policy/approval-policy-types";
import { TApprovalRequestGrantsDALFactory } from "@app/services/approval-policy/approval-request-dal";

import { findPolicyForHook } from "./agent-vault-ce-approval-fns";
import { AvCeApprovalRequestDataSchema, TAvCeApprovalPolicyInputs } from "./agent-vault-ce-approval-types";

const DEFAULT_GRANT_TTL_MINUTES = 30;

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

// Requests are opened by the broker when an approval hook matches, never through the shared request endpoints,
// so there is nothing to match from outside. A grant covers exactly one request fingerprint and is consumed by it.
export const avCeApprovalResourceFactory = ({
  approvalPolicyDAL,
  approvalRequestGrantsDAL,
  orgPermissionService
}: TDep): TApprovalResource =>
  ({
    matchPolicy: async (projectId: string, inputs: TAvCeApprovalPolicyInputs) => {
      const policies = await approvalPolicyDAL.find({ projectId, type: ApprovalPolicyType.CeAgentVaultRequest });
      const policy = findPolicyForHook(policies, inputs.hookId);
      if (!policy) return null;

      const [steps, bypassers] = await Promise.all([
        approvalPolicyDAL.findStepsByPolicyId(policy.id),
        approvalPolicyDAL.findBypassersByPolicyId(policy.id)
      ]);
      return { ...policy, steps, bypassers };
    },

    canAccess: async (projectId: string, _actorId: string, inputs: { fingerprint: string }) => {
      const grants = await approvalRequestGrantsDAL.find({
        type: ApprovalPolicyType.CeAgentVaultRequest,
        status: ApprovalRequestGrantStatus.Active,
        projectId,
        revokedAt: null
      });
      const now = new Date();
      return (
        grants.find(
          (grant) =>
            (!grant.expiresAt || new Date(grant.expiresAt) > now) &&
            (grant.attributes as { fingerprint?: string } | null)?.fingerprint === inputs.fingerprint
        ) ?? null
      );
    },

    validateConstraints: () => ({ valid: true }),

    postApprovalTxRoutine: async (request: TApprovalRequest, tx: Knex) => {
      const { fingerprint } = AvCeApprovalRequestDataSchema.parse(
        (request.requestData as { requestData: unknown }).requestData
      );
      const grant = await approvalRequestGrantsDAL.create(
        {
          projectId: request.projectId,
          requestId: request.id,
          granteeUserId: request.requesterId ?? null,
          status: ApprovalRequestGrantStatus.Active,
          type: ApprovalPolicyType.CeAgentVaultRequest,
          attributes: { fingerprint },
          expiresAt: new Date(Date.now() + DEFAULT_GRANT_TTL_MINUTES * 60_000),
          isBreakGlass: false,
          bypassReason: null
        },
        tx
      );
      return { grantId: grant.id };
    },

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
    }
  }) as unknown as TApprovalResource;
