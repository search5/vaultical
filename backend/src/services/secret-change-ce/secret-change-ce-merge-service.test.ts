import { describe, expect, it, vi } from "vitest";

import { ActorType } from "@app/lib/auth/actor-types";
import { ApprovalRequestStatus } from "@app/services/approval-policy/approval-policy-enums";

import { secretChangeCeMergeServiceFactory } from "./secret-change-ce-merge-service";

const REQUEST = "req-1";
const actor = { type: ActorType.USER, id: "u-2", orgId: "org-1" } as never;
const tx = {} as never;

const commit = (over: object = {}) => ({
  id: "c-1",
  op: "update",
  key: "A",
  secretId: "s-1",
  secretVersion: "v-1",
  tagIds: [],
  ...over
});

const build = (
  opts: {
    status?: ApprovalRequestStatus;
    hasMerged?: boolean;
    commits?: ReturnType<typeof commit>[];
    latest?: Record<string, { id: string }>;
    assertCanMerge?: () => Promise<void>;
  } = {}
) => {
  const secretChange = { id: "sc-1", approvalRequestId: REQUEST, folderId: "f-1", hasMerged: opts.hasMerged ?? false };
  const update = vi.fn(async () => secretChange);
  const applyCommits = vi.fn(async () => {});
  const service = secretChangeCeMergeServiceFactory({
    approvalRequestDAL: {
      findByIdForUpdate: vi.fn(async () => ({
        id: REQUEST,
        projectId: "proj-1",
        organizationId: "org-1",
        requesterId: "u-1",
        status: opts.status ?? ApprovalRequestStatus.Approved
      }))
    } as never,
    secretChangeCeRequestDAL: {
      findByApprovalRequestId: vi.fn(async () => secretChange),
      findCommits: vi.fn(async () => opts.commits ?? [commit()]),
      updateById: update
    } as never,
    secretVersionDAL: {
      findLatestVersionMany: vi.fn(async () => opts.latest ?? { "s-1": { id: "v-1" } })
    } as never,
    applyCommits,
    transaction: ((fn: (t: unknown) => Promise<unknown>) => fn(tx)) as never,
    assertCanMerge: opts.assertCanMerge ?? (async () => {})
  });
  return { service, applyCommits, update };
};

describe("secretChangeCeMergeService.merge", () => {
  it("applies the commits of an approved request and marks it merged", async () => {
    const { service, applyCommits, update } = build();
    await service.merge({ requestId: REQUEST, actor }, tx);

    expect(applyCommits).toHaveBeenCalledWith(
      expect.objectContaining({ folderId: "f-1", projectId: "proj-1", orgId: "org-1", actor, tx })
    );
    expect(update).toHaveBeenCalledWith("sc-1", { hasMerged: true, statusChangedByUserId: "u-2", conflicts: null }, tx);
  });

  it.each([ApprovalRequestStatus.Pending, ApprovalRequestStatus.Rejected, ApprovalRequestStatus.Cancelled])(
    "refuses a request that is %s",
    async (status) => {
      const { service, applyCommits } = build({ status });
      await expect(service.merge({ requestId: REQUEST, actor }, tx)).rejects.toThrow(/approved/i);
      expect(applyCommits).not.toHaveBeenCalled();
    }
  );

  it("refuses a request that already merged", async () => {
    const { service } = build({ hasMerged: true });
    await expect(service.merge({ requestId: REQUEST, actor }, tx)).rejects.toThrow(/already/i);
  });

  it("records a conflict and refuses when the secret changed after the request was made", async () => {
    const { service, applyCommits, update } = build({ latest: { "s-1": { id: "v-2" } } });
    await expect(service.merge({ requestId: REQUEST, actor }, tx)).rejects.toThrow(/changed since/i);
    expect(applyCommits).not.toHaveBeenCalled();
    expect(update).toHaveBeenCalledWith("sc-1", { conflicts: [{ key: "A", op: "update", reason: "changed" }] }, tx);
  });

  it("refuses a caller who may not merge", async () => {
    const { service, applyCommits } = build({
      assertCanMerge: async () => {
        throw new Error("forbidden");
      }
    });
    await expect(service.merge({ requestId: REQUEST, actor }, tx)).rejects.toThrow("forbidden");
    expect(applyCommits).not.toHaveBeenCalled();
  });
});
