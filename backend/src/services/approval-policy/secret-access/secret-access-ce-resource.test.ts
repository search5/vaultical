import { Permission } from "@app/domains/platform/access-control/ce/module";
import { ProjectPermissionActions, ProjectPermissionSub } from "@app/domains/platform/projects/ce/module";

import { ApplicationApprovalPolicyPermissionActions } from "@app/domains/certificates/cert-manager/ce/module";
import { secretAccessCeApprovalResourceFactory } from "./secret-access-ce-resource";

const base = {
  matchPolicy: vi.fn(),
  canAccess: vi.fn(),
  validateConstraints: vi.fn()
};

const build = (rules: { action: string; subject: string }[]) =>
  secretAccessCeApprovalResourceFactory({
    baseResource: base as never,
    projectPermissionService: {
      getProjectPermission: async () => Permission.fromRules({ rules: rules as never })
    } as never
  });

const call = (resource: ReturnType<typeof build>, action: ApplicationApprovalPolicyPermissionActions) =>
  resource.assertCanManagePolicy({ projectId: "p", scopeId: null, actor: {} as never, action });

describe("secretAccessCeApprovalResource", () => {
  it("keeps the base resource behavior", () => {
    const resource = build([]);
    expect(resource.matchPolicy).toBe(base.matchPolicy);
    expect(resource.validateConstraints).toBe(base.validateConstraints);
  });

  it.each([
    [ApplicationApprovalPolicyPermissionActions.Read, ProjectPermissionActions.Read],
    [ApplicationApprovalPolicyPermissionActions.Create, ProjectPermissionActions.Create],
    [ApplicationApprovalPolicyPermissionActions.Edit, ProjectPermissionActions.Edit],
    [ApplicationApprovalPolicyPermissionActions.Delete, ProjectPermissionActions.Delete]
  ])("allows %s with SecretApproval %s", async (action, projectAction) => {
    const resource = build([{ action: projectAction, subject: ProjectPermissionSub.SecretApproval }]);
    await expect(call(resource, action)).resolves.toBeUndefined();
  });

  it("refuses a policy change without the SecretApproval permission", async () => {
    const resource = build([{ action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.SecretApproval }]);
    await expect(call(resource, ApplicationApprovalPolicyPermissionActions.Create)).rejects.toThrow();
  });
});
