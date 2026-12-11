import { ApprovalPolicyScope, ApprovalPolicyType, ApproverType } from "../approval-policy-enums";
import { TApprovalActorContext } from "../approval-policy-types";
import { secretAccessCeServiceFactory } from "./secret-access-ce-service";

const PROJECT = "11111111-1111-4111-8111-111111111111";
const ENV_DEV = "22222222-2222-4222-8222-222222222221";
const ENV_PROD = "22222222-2222-4222-8222-222222222222";
const POLICY = "33333333-3333-4333-8333-333333333333";
const APPROVER = "44444444-4444-4444-8444-444444444444";

const actor = {
  id: "55555555-5555-4555-8555-555555555555",
  orgId: "org-1",
  type: "user"
} as never as TApprovalActorContext;

const steps = [{ requiredApprovals: 1, approvers: [{ type: ApproverType.User, id: APPROVER }] }];
const constraints = {
  allowedSelfApprovals: false,
  requestExpirationTime: null,
  maxTimePeriod: null,
  requireJustification: false
};

const matchedPolicy = {
  id: POLICY,
  projectId: PROJECT,
  organizationId: "org-1",
  type: ApprovalPolicyType.SecretAccess,
  steps,
  constraints: { version: 1, constraints: { ...constraints, requestExpirationTime: "1d", requireJustification: true } }
};

const build = (opts: { envFail?: boolean; matched?: unknown } = {}) => {
  const envRows: { policyId: string; envId: string; secretPath: string }[] = [];
  const approvalPolicyService = {
    create: vi.fn(async () => ({ policy: { id: POLICY, name: "p", steps, bypassers: [] } })),
    deleteById: vi.fn(async () => ({})),
    list: vi.fn(async () => ({ policies: [{ id: POLICY, name: "p" }], projectId: PROJECT })),
    updateById: vi.fn(async () => ({ policy: { id: POLICY, name: "p2" } })),
    getById: vi.fn(async () => ({ policy: { id: POLICY, projectId: PROJECT, type: ApprovalPolicyType.SecretAccess } })),
    matchPolicy: vi.fn(async () => (opts.matched === undefined ? matchedPolicy : opts.matched)),
    createRequestFromPolicy: vi.fn(async () => ({ request: { id: "req-1" }, notifyApprovers: async () => {} }))
  };
  const approvalPolicySecretEnvironmentDAL = {
    create: vi.fn(async (row: { policyId: string; envId: string; secretPath: string }) => {
      if (opts.envFail) throw new Error("db");
      envRows.push(row);
      return row;
    }),
    delete: vi.fn(async ({ policyId }: { policyId: string }) => {
      for (let i = envRows.length - 1; i >= 0; i -= 1) if (envRows[i].policyId === policyId) envRows.splice(i, 1);
    }),
    find: vi.fn(async ({ policyId }: { policyId: string }) => envRows.filter((r) => r.policyId === policyId))
  };
  const projectEnvDAL = {
    find: vi.fn(async () => [
      { id: ENV_DEV, slug: "dev" },
      { id: ENV_PROD, slug: "prod" }
    ])
  };
  const service = secretAccessCeServiceFactory({
    approvalPolicyService: approvalPolicyService as never,
    approvalPolicySecretEnvironmentDAL: approvalPolicySecretEnvironmentDAL as never,
    projectEnvDAL: projectEnvDAL as never,
    projectPermissionService: { getProjectPermission: vi.fn(async () => ({})) } as never,
    userDAL: {
      findById: vi.fn(async () => ({
        id: actor.id,
        email: "a@example.com",
        firstName: "A",
        lastName: "B",
        username: "ab"
      }))
    } as never
  });
  return { service, approvalPolicyService, envRows };
};

describe("secretAccessCeService", () => {
  it("creates the policy on the shared module and binds each environment to the secret path", async () => {
    const { service, approvalPolicyService, envRows } = build();
    const result = await service.createPolicy({
      actor,
      projectId: PROJECT,
      name: "prod access",
      environments: ["dev", "prod"],
      secretPath: "/apps/**",
      steps,
      constraints
    });

    expect(approvalPolicyService.create).toHaveBeenCalledWith(
      ApprovalPolicyType.SecretAccess,
      expect.objectContaining({
        scope: ApprovalPolicyScope.Project,
        scopeId: PROJECT,
        conditions: {},
        constraints,
        steps
      }),
      actor
    );
    expect(envRows).toEqual([
      { policyId: POLICY, envId: ENV_DEV, secretPath: "/apps/**" },
      { policyId: POLICY, envId: ENV_PROD, secretPath: "/apps/**" }
    ]);
    expect(result.policy.environments.map((e) => e.slug)).toEqual(["dev", "prod"]);
  });

  it("rejects an environment slug the project does not have, before creating anything", async () => {
    const { service, approvalPolicyService } = build();
    await expect(
      service.createPolicy({
        actor,
        projectId: PROJECT,
        name: "x",
        environments: ["staging"],
        secretPath: "/",
        steps,
        constraints
      })
    ).rejects.toThrow(/staging/);
    expect(approvalPolicyService.create).not.toHaveBeenCalled();
  });

  it("removes the policy again when binding its environments fails", async () => {
    const { service, approvalPolicyService } = build({ envFail: true });
    await expect(
      service.createPolicy({
        actor,
        projectId: PROJECT,
        name: "x",
        environments: ["dev"],
        secretPath: "/",
        steps,
        constraints
      })
    ).rejects.toThrow();
    expect(approvalPolicyService.deleteById).toHaveBeenCalledWith(POLICY, actor, ApprovalPolicyType.SecretAccess);
  });

  it("lists policies with their environment bindings", async () => {
    const { service, envRows } = build();
    envRows.push({ policyId: POLICY, envId: ENV_DEV, secretPath: "/" });
    const { policies } = await service.listPolicies({ actor, projectId: PROJECT });
    expect(policies[0].environments).toEqual([{ id: ENV_DEV, slug: "dev", secretPath: "/" }]);
  });

  it("replaces the bindings when an update names environments or a path", async () => {
    const { service, envRows } = build();
    envRows.push({ policyId: POLICY, envId: ENV_DEV, secretPath: "/" });
    await service.updatePolicy({ actor, policyId: POLICY, environments: ["prod"], secretPath: "/db" });
    expect(envRows).toEqual([{ policyId: POLICY, envId: ENV_PROD, secretPath: "/db" }]);
  });

  it("keeps the bindings when an update changes neither", async () => {
    const { service, envRows } = build();
    envRows.push({ policyId: POLICY, envId: ENV_DEV, secretPath: "/" });
    await service.updatePolicy({ actor, policyId: POLICY, name: "renamed" });
    expect(envRows).toEqual([{ policyId: POLICY, envId: ENV_DEV, secretPath: "/" }]);
  });

  describe("createRequest", () => {
    const input = {
      actor,
      projectId: PROJECT,
      environment: "prod",
      secretPath: "/apps/api",
      permissions: [{ action: ["read"], subject: "secrets" }],
      isTemporary: true,
      temporaryRange: "1h",
      justification: "debugging"
    };

    it("matches the policy for the environment and path and opens a request with its expiry", async () => {
      const { service, approvalPolicyService } = build();
      await service.createRequest(input);

      expect(approvalPolicyService.matchPolicy).toHaveBeenCalledWith(ApprovalPolicyType.SecretAccess, PROJECT, {
        envId: ENV_PROD,
        secretPath: "/apps/api",
        permissions: input.permissions,
        isTemporary: true
      });
      const call = (approvalPolicyService.createRequestFromPolicy.mock.calls[0] as unknown[])[0] as Record<
        string,
        unknown
      >;
      expect(call).toMatchObject({
        projectId: PROJECT,
        organizationId: "org-1",
        requestData: { permissions: input.permissions, isTemporary: true, temporaryRange: "1h" },
        justification: "debugging",
        requesterName: "A B",
        requesterEmail: "a@example.com"
      });
      expect(call.expiresAt).toBeInstanceOf(Date);
    });

    it("refuses when no policy governs the environment and path", async () => {
      const { service } = build({ matched: null });
      await expect(service.createRequest(input)).rejects.toThrow(/No policy/);
    });

    it("refuses a missing justification when the policy requires one", async () => {
      const { service } = build();
      await expect(service.createRequest({ ...input, justification: undefined })).rejects.toThrow(/justification/i);
    });

    it("refuses a time range beyond the policy's maximum", async () => {
      const { service } = build({
        matched: {
          ...matchedPolicy,
          constraints: {
            version: 1,
            constraints: { ...constraints, maxTimePeriod: "30m", requireJustification: false }
          }
        }
      });
      await expect(service.createRequest(input)).rejects.toThrow(/limited to 30m/);
    });
  });
});
