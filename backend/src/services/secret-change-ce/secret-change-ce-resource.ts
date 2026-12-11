import { ApplicationApprovalPolicyPermissionActions } from "@app/domains/certificates/cert-manager/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionSub,
  TProjectPermissionService
} from "@app/domains/platform/projects/ce/module";
import { TApprovalActorContext, TApprovalResource } from "@app/services/approval-policy/approval-policy-types";

const POLICY_ACTION_TO_PROJECT_ACTION: Record<ApplicationApprovalPolicyPermissionActions, ProjectPermissionActions> = {
  [ApplicationApprovalPolicyPermissionActions.Read]: ProjectPermissionActions.Read,
  [ApplicationApprovalPolicyPermissionActions.Create]: ProjectPermissionActions.Create,
  [ApplicationApprovalPolicyPermissionActions.Edit]: ProjectPermissionActions.Edit,
  [ApplicationApprovalPolicyPermissionActions.Delete]: ProjectPermissionActions.Delete
};

// Requests are opened by the secret write paths through secretChangeCeService, never through the shared request
// endpoints, so matching and access checks have nothing to answer here.
export const secretChangeCeApprovalResourceFactory = ({
  projectPermissionService
}: {
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
}): TApprovalResource =>
  ({
    matchPolicy: async () => null,
    canAccess: async () => null,
    validateConstraints: () => ({ valid: true }),
    assertCanManagePolicy: async ({ projectId, actor, action }) => {
      const permission = await projectPermissionService.getProjectPermission({
        actor: actor as TApprovalActorContext,
        projectId
      });
      permission.assert({
        action: POLICY_ACTION_TO_PROJECT_ACTION[action],
        subject: ProjectPermissionSub.SecretApproval
      });
    }
  }) as TApprovalResource;
