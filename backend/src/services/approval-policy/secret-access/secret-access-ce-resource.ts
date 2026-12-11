import { ApplicationApprovalPolicyPermissionActions } from "@app/domains/certificates/cert-manager/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionSub,
  TProjectPermissionService
} from "@app/domains/platform/projects/ce/module";

import { TApprovalActorContext, TApprovalResource } from "../approval-policy-types";
import { TSecretAccessApprovalGlobalResource } from "./secret-access-policy-factory";
import { TSecretAccessPolicy, TSecretAccessPolicyInputs, TSecretAccessRequestData } from "./secret-access-policy-types";

const POLICY_ACTION_TO_PROJECT_ACTION: Record<ApplicationApprovalPolicyPermissionActions, ProjectPermissionActions> = {
  [ApplicationApprovalPolicyPermissionActions.Read]: ProjectPermissionActions.Read,
  [ApplicationApprovalPolicyPermissionActions.Create]: ProjectPermissionActions.Create,
  [ApplicationApprovalPolicyPermissionActions.Edit]: ProjectPermissionActions.Edit,
  [ApplicationApprovalPolicyPermissionActions.Delete]: ProjectPermissionActions.Delete
};

type TSecretAccessCeApprovalResourceDep = {
  baseResource: TSecretAccessApprovalGlobalResource;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
};

// The service passes its full actor context here although the hook types it as the narrower TApprovalActor.
// Secret access policies are managed with the project's SecretApproval permission, not the project admin role the
// shared module falls back to.
export const secretAccessCeApprovalResourceFactory = ({
  baseResource,
  projectPermissionService
}: TSecretAccessCeApprovalResourceDep) =>
  ({
    ...baseResource,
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
  }) satisfies Pick<
    TApprovalResource<TSecretAccessPolicyInputs, TSecretAccessPolicy, TSecretAccessRequestData>,
    "assertCanManagePolicy"
  >;
