import { describe, expect, it, vi } from "vitest";

import { avCeApprovalResourceFactory } from "./agent-vault-ce-approval-resource";

const HOOK = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const FINGERPRINT = "a".repeat(64);

const build = (overrides: { grants?: unknown[]; policies?: unknown[] } = {}) => {
  const create = vi.fn<(data: Record<string, unknown>, tx?: unknown) => Promise<Record<string, unknown>>>(
    async (data) => ({ id: "g1", ...data })
  );
  const resource = avCeApprovalResourceFactory({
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

describe("avCeApprovalResource", () => {
  it("matches the policy bound to the hook", async () => {
    const { resource } = build({
      policies: [{ id: "p", conditions: { version: 1, conditions: { hookId: HOOK } } }]
    });
    expect(await resource.matchPolicy("proj", { hookId: HOOK } as never)).toMatchObject({ id: "p", bypassers: [] });
    expect(await resource.matchPolicy("proj", { hookId: "other" } as never)).toBeNull();
  });

  it("finds a live grant only for the same request fingerprint", async () => {
    const future = new Date(Date.now() + 60_000);
    const { resource } = build({
      grants: [
        { id: "other", attributes: { fingerprint: "b".repeat(64) }, expiresAt: future },
        { id: "expired", attributes: { fingerprint: FINGERPRINT }, expiresAt: new Date(Date.now() - 1000) },
        { id: "live", attributes: { fingerprint: FINGERPRINT }, expiresAt: future }
      ]
    });
    expect((await resource.canAccess("proj", "user", { fingerprint: FINGERPRINT } as never))?.id).toBe("live");
  });

  it("issues a grant bound to the fingerprint that lasts the policy's grant time", async () => {
    const { resource, create } = build();
    const before = Date.now();
    const result = await resource.postApprovalTxRoutine!(
      {
        id: "req",
        projectId: "proj",
        requesterId: null,
        requestData: {
          version: 1,
          requestData: {
            hookId: HOOK,
            credentialId: HOOK,
            method: "POST",
            target: "https://api.example.com/x",
            fingerprint: FINGERPRINT,
            sessionId: HOOK
          }
        }
      } as never,
      "tx" as never
    );
    expect(result).toEqual({ grantId: "g1" });
    const [data] = create.mock.calls[0] as [{ attributes: unknown; expiresAt: Date; requestId: string }];
    expect(data.attributes).toEqual({ fingerprint: FINGERPRINT });
    expect(data.requestId).toBe("req");
    expect(data.expiresAt.getTime()).toBeGreaterThanOrEqual(before + 30 * 60_000);
  });
});
