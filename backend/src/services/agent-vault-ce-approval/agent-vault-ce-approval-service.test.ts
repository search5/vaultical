import { describe, expect, it, vi } from "vitest";

import { avCeApprovalServiceFactory } from "./agent-vault-ce-approval-service";

const HOOK = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const FINGERPRINT = "a".repeat(64);

const request = {
  hookId: HOOK,
  credentialId: HOOK,
  method: "POST",
  target: "https://api.example.com/x",
  fingerprint: FINGERPRINT,
  sessionId: HOOK
};

const build = (options: { policy?: unknown; grant?: unknown; tx?: unknown } = {}) => {
  const createRequestFromPolicy = vi.fn(async () => ({
    request: { id: "req-1" },
    notifyApprovers: vi.fn(async () => {})
  }));
  const update = vi.fn(async () => ({}));
  const matchPolicy = vi.fn(async () =>
    "policy" in options ? options.policy : { id: "pol-1", organizationId: "org-1" }
  );
  const create = vi.fn(async () => ({ policy: { id: "pol-1" } }));
  const service = avCeApprovalServiceFactory({
    approvalPolicyService: {
      create,
      list: vi.fn(),
      getById: vi.fn(),
      updateById: vi.fn(),
      deleteById: vi.fn(),
      matchPolicy,
      createRequestFromPolicy
    } as never,
    approvalRequestGrantsDAL: {
      transaction: vi.fn(async (fn: (tx: unknown) => unknown) => fn("tx")),
      find: vi.fn(async () => ("grant" in options ? [options.grant] : [])),
      updateById: update
    } as never,
    approvalRequestDAL: {
      findById: vi.fn(async () => ({ id: "req-1", projectId: "proj-1", status: "pending" }))
    } as never
  });
  return { service, createRequestFromPolicy, update, matchPolicy, create };
};

describe("avCeApprovalService", () => {
  it("opens a request for a user's session", async () => {
    const { service, createRequestFromPolicy } = build();
    const result = await service.requestApproval({
      orgId: "org-1",
      projectId: "proj-1",
      session: { actorType: "user", actorId: "user-1", name: "Ada", email: "ada@example.com" },
      request
    });
    expect(result.requestId).toBe("req-1");
    expect(createRequestFromPolicy).toHaveBeenCalledWith(
      expect.objectContaining({
        projectId: "proj-1",
        requestData: request,
        requesterUserId: "user-1",
        machineIdentityId: undefined
      })
    );
  });

  it("opens a request for a machine identity's session", async () => {
    const { service, createRequestFromPolicy } = build();
    await service.requestApproval({
      orgId: "org-1",
      projectId: "proj-1",
      session: { actorType: "identity", actorId: "ident-1", name: "ci", email: "" },
      request
    });
    expect(createRequestFromPolicy).toHaveBeenCalledWith(
      expect.objectContaining({ machineIdentityId: "ident-1", requesterUserId: undefined })
    );
  });

  it("reports that no policy governs the hook", async () => {
    const { service } = build({ policy: null });
    await expect(
      service.requestApproval({
        orgId: "org-1",
        projectId: "proj-1",
        session: { actorType: "user", actorId: "u", name: "a", email: "a" },
        request
      })
    ).rejects.toThrow("No approval policy governs");
  });

  it("consumes a live grant exactly once", async () => {
    const grant = {
      id: "g1",
      requestId: "req-1",
      attributes: { fingerprint: FINGERPRINT },
      expiresAt: new Date(Date.now() + 60_000)
    };
    const { service, update } = build({ grant });
    expect(await service.consumeGrant({ projectId: "proj-1", requestId: "req-1", fingerprint: FINGERPRINT })).toBe(
      true
    );
    expect(update).toHaveBeenCalledWith("g1", expect.objectContaining({ status: "revoked" }), "tx");
  });

  it("refuses a grant for a different request body", async () => {
    const grant = {
      id: "g1",
      requestId: "req-1",
      attributes: { fingerprint: "b".repeat(64) },
      expiresAt: new Date(Date.now() + 60_000)
    };
    const { service, update } = build({ grant });
    expect(await service.consumeGrant({ projectId: "proj-1", requestId: "req-1", fingerprint: FINGERPRINT })).toBe(
      false
    );
    expect(update).not.toHaveBeenCalled();
  });

  it("reports the status of a request in the project", async () => {
    const { service } = build();
    expect(await service.getRequestStatus({ projectId: "proj-1", requestId: "req-1" })).toEqual({ status: "pending" });
    expect(await service.getRequestStatus({ projectId: "other", requestId: "req-1" })).toBeNull();
  });
});
