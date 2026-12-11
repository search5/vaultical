import { describe, expect, it, vi } from "vitest";

import { secretChangeCeDetailServiceFactory } from "./secret-change-ce-detail-service";

const build = (overrides: { request?: unknown; extension?: unknown } = {}) => {
  const assertCanRead = vi.fn(async () => {});
  const service = secretChangeCeDetailServiceFactory({
    approvalRequestDAL: {
      findById: vi.fn(async () => ("request" in overrides ? overrides.request : { id: "r", projectId: "p" }))
    } as never,
    secretChangeCeRequestDAL: {
      findDetailByApprovalRequestId: vi.fn(async () =>
        "extension" in overrides
          ? overrides.extension
          : {
              slug: "ABC",
              hasMerged: false,
              commitMessage: "msg",
              folderId: "f",
              commits: [
                {
                  id: "c1",
                  op: "update",
                  key: "DB_URL",
                  secretId: "s1",
                  secretVersion: "v1",
                  encryptedValue: Buffer.from("secret"),
                  encryptedComment: null,
                  tagIds: ["t1"]
                }
              ]
            }
      )
    } as never,
    assertCanRead
  });
  return { service, assertCanRead };
};

describe("secretChangeCeDetailService", () => {
  it("returns the commits without their values", async () => {
    const { service, assertCanRead } = build();
    const result = await service.getDetail({ requestId: "r", actor: {} as never });
    expect(assertCanRead).toHaveBeenCalledWith({ actor: {}, projectId: "p" });
    expect(result).toEqual({
      slug: "ABC",
      hasMerged: false,
      commitMessage: "msg",
      folderId: "f",
      commits: [
        { id: "c1", op: "update", key: "DB_URL", secretId: "s1", tagIds: ["t1"], hasValue: true, hasComment: false }
      ]
    });
  });

  it("rejects an unknown request", async () => {
    const { service } = build({ request: null });
    await expect(service.getDetail({ requestId: "x", actor: {} as never })).rejects.toThrow("not found");
  });
});
