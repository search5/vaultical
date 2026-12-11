import { describe, expect, it, vi } from "vitest";

import { pamCeApprovalResourceFactory } from "./pam-ce-approval-resource";

const build = (overrides: { grants?: unknown[]; policies?: unknown[] } = {}) => {
  const create = vi.fn<(data: Record<string, unknown>, tx?: unknown) => Promise<Record<string, unknown>>>(
    async (data) => ({ id: "g1", ...data })
  );
  const resource = pamCeApprovalResourceFactory({
    approvalPolicyDAL: {
      find: vi.fn(async () => overrides.policies ?? []),
      findStepsByPolicyId: vi.fn(async () => [{ requiredApprovals: 1, approvers: [] }]),
      findBypassersByPolicyId: vi.fn(async () => [])
    } as never,
    approvalRequestGrantsDAL: { find: vi.fn(async () => overrides.grants ?? []), create } as never,
    orgPermissionService: { getOrgPermission: vi.fn(async () => ({ assert: vi.fn(), can: () => true })) } as never
  });
  return { resource, create };
};

const ACCOUNT = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const accountInputs = { accountId: "acc", resourceId: "res" } as never;

describe("pamCeApprovalResource", () => {
  it("matches the policy bound to the account and loads its steps", async () => {
    const { resource } = build({
      policies: [{ id: "p", conditions: { version: 1, conditions: { targetType: "account", targetId: "acc" } } }]
    });
    const policy = await resource.matchPolicy("proj", accountInputs);
    expect(policy).toMatchObject({ id: "p", steps: [{ requiredApprovals: 1, approvers: [] }], bypassers: [] });
  });

  it("returns nothing when no policy governs the account", async () => {
    const { resource } = build({ policies: [] });
    expect(await resource.matchPolicy("proj", accountInputs)).toBeNull();
  });

  it("finds a live grant for the account and skips expired or other accounts' grants", async () => {
    const future = new Date(Date.now() + 60_000);
    const past = new Date(Date.now() - 60_000);
    const { resource } = build({
      grants: [
        { id: "old", attributes: { accountId: "acc" }, expiresAt: past },
        { id: "other", attributes: { accountId: "x" }, expiresAt: future },
        { id: "live", attributes: { accountId: "acc" }, expiresAt: future }
      ]
    });
    expect((await resource.canAccess("proj", "user", accountInputs))?.id).toBe("live");
  });

  it("grants access for the requested minutes once the request is approved", async () => {
    const { resource, create } = build();
    const before = Date.now();
    const result = await resource.postApprovalTxRoutine!(
      {
        id: "req",
        projectId: "proj",
        requesterId: "user",
        requestData: { version: 1, requestData: { accountId: ACCOUNT, ttlMinutes: 30 } }
      } as never,
      "tx" as never
    );
    expect(result).toEqual({ grantId: "g1" });
    const [data, tx] = create.mock.calls[0] as [
      { attributes: unknown; expiresAt: Date; granteeUserId: string },
      unknown
    ];
    expect(tx).toBe("tx");
    expect(data.granteeUserId).toBe("user");
    expect(data.attributes).toEqual({ accountId: ACCOUNT });
    expect(data.expiresAt.getTime()).toBeGreaterThanOrEqual(before + 30 * 60_000);
  });

  it("refuses to grant access to a requester who no longer exists", async () => {
    const { resource } = build();
    await expect(
      resource.postApprovalTxRoutine!({ id: "r", requesterId: null, requestData: {} } as never, "tx" as never)
    ).rejects.toThrow("no longer exists");
  });
});
