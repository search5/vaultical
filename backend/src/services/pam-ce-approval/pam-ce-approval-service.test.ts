import { describe, expect, it, vi } from "vitest";

import { pamCeApprovalServiceFactory } from "./pam-ce-approval-service";

const ACCOUNT = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const RESOURCE = "7a1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5c";
const actor = { id: "user-1", type: "user", orgId: "org-1" } as never;

const build = (options: { policy?: unknown; account?: unknown; grant?: unknown } = {}) => {
  const createRequestFromPolicy = vi.fn(async () => ({
    request: { id: "req-1" },
    notifyApprovers: vi.fn(async () => {})
  }));
  const create = vi.fn(async () => ({ policy: { id: "pol-1" } }));
  const listRequests = vi.fn(async () => ({ requests: [{ id: "req-1" }], projectId: "proj-1" }));
  const matchPolicy = vi.fn(async () =>
    "policy" in options
      ? options.policy
      : {
          id: "pol-1",
          organizationId: "org-1",
          constraints: { constraints: { allowedSelfApprovals: false, maxTtlMinutes: 60 } }
        }
  );
  const service = pamCeApprovalServiceFactory({
    approvalPolicyService: {
      create,
      list: vi.fn(async () => ({ policies: [{ id: "pol-1" }] })),
      getById: vi.fn(),
      updateById: vi.fn(),
      deleteById: vi.fn(),
      matchPolicy,
      createRequestFromPolicy,
      listRequests
    } as never,
    resolveProjectId: vi.fn(async () => "proj-1"),
    findAccount: vi.fn(async () =>
      "account" in options ? options.account : { id: ACCOUNT, name: "root", resourceId: RESOURCE, maxSessionTtlMinutes: 120 }
    ) as never,
    findUser: vi.fn(async () => ({
      firstName: "Ada",
      lastName: "L",
      username: "ada",
      email: "ada@example.com"
    })) as never,
    canAccess: vi.fn(async () => ("grant" in options ? options.grant : null)) as never
  });
  return { service, create, createRequestFromPolicy, matchPolicy, listRequests };
};

describe("pamCeApprovalService", () => {
  it("binds a new policy to its account in the policy's conditions", async () => {
    const { service, create } = build();
    await service.createPolicy({
      actor,
      name: "Prod",
      targetType: "account",
      targetId: ACCOUNT,
      steps: [],
      constraints: { allowedSelfApprovals: false, maxTtlMinutes: null }
    });
    expect(create).toHaveBeenCalledWith(
      "ce-pam-access",
      expect.objectContaining({
        scope: "project",
        scopeId: "proj-1",
        conditions: { targetType: "account", targetId: ACCOUNT }
      }),
      actor
    );
  });

  it("opens a request under the policy that governs the account", async () => {
    const { service, createRequestFromPolicy } = build();
    const result = await service.createRequest({ actor, accountId: ACCOUNT, ttlMinutes: 30, justification: "deploy" });
    expect(result.request.id).toBe("req-1");
    expect(result.audit).toEqual(expect.objectContaining({ accountId: ACCOUNT, accountName: "root", ttlMinutes: 30 }));
    expect(createRequestFromPolicy).toHaveBeenCalledWith(
      expect.objectContaining({
        projectId: "proj-1",
        requestData: { accountId: ACCOUNT, ttlMinutes: 30 },
        justification: "deploy",
        requesterUserId: "user-1",
        requesterName: "Ada L"
      })
    );
  });

  it("limits the request to the account's longest session", async () => {
    const { service, createRequestFromPolicy } = build();
    await service.createRequest({ actor, accountId: ACCOUNT, ttlMinutes: 600 });
    const [args] = createRequestFromPolicy.mock.calls[0] as unknown as [{ requestData: { ttlMinutes: number } }];
    expect(args.requestData.ttlMinutes).toBe(120);
  });

  it("refuses when no policy governs the account", async () => {
    const { service } = build({ policy: null });
    await expect(service.createRequest({ actor, accountId: ACCOUNT, ttlMinutes: 30 })).rejects.toThrow(
      "No approval policy governs this PAM account"
    );
  });

  it("refuses a request for an account that does not exist", async () => {
    const { service } = build({ account: null });
    await expect(service.createRequest({ actor, accountId: ACCOUNT, ttlMinutes: 30 })).rejects.toThrow("not found");
  });

  it("reports a live grant's end for the session gate", async () => {
    const expiresAt = new Date(Date.now() + 60_000);
    const { service } = build({ grant: { requestId: "req-1", expiresAt } });
    expect(await service.findActiveGrant({ orgId: "org-1", userId: "user-1", accountId: ACCOUNT })).toEqual({
      requestId: "req-1",
      expiresAt
    });
  });

  it("lists the requests of the organization's PAM project", async () => {
    const { service, listRequests } = build();
    const result = await service.listRequests({ actor });
    expect(listRequests).toHaveBeenCalledWith("ce-pam-access", "project", "proj-1", actor);
    expect(result.requests).toEqual([{ id: "req-1" }]);
  });
});
