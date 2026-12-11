import { describe, expect, it, vi } from "vitest";

import { ActorType } from "@app/lib/auth/actor-types";

import { secretChangeCeRequestServiceFactory } from "./secret-change-ce-request-service";
import { SecretChangeCeOperation } from "./secret-change-ce-types";

const policyRow = { id: "pol-1", projectId: "proj-1", organizationId: "org-1", type: "ce-secret-change" };
const commits = [{ op: SecretChangeCeOperation.Create, key: "A", encryptedValue: Buffer.from("x") }];

const build = (opts: { policy?: unknown } = {}) => {
  const createRequestFromPolicy = vi.fn(async () => ({
    request: { id: "req-1" },
    notifyApprovers: vi.fn(async () => {})
  }));
  const insertWithCommits = vi.fn<(input: { slug: string }) => Promise<{ id: string; slug: string }>>(async () => ({
    id: "sc-1",
    slug: "ABC"
  }));
  const service = secretChangeCeRequestServiceFactory({
    approvalPolicyService: { createRequestFromPolicy } as never,
    approvalPolicyDAL: {
      findById: vi.fn(async () => ("policy" in opts ? opts.policy : policyRow)),
      findStepsByPolicyId: vi.fn(async () => [{ id: "step-1" }])
    } as never,
    secretChangeCeRequestDAL: { insertWithCommits } as never,
    userDAL: {
      findById: vi.fn(async () => ({ id: "u-1", username: "ab", email: "a@x.io", firstName: "A", lastName: "B" }))
    } as never,
    identityDAL: { findById: vi.fn(async () => ({ id: "i-1", name: "ci-bot" })) } as never
  });
  return { service, createRequestFromPolicy, insertWithCommits };
};

const tx = {} as never;

describe("secretChangeCeRequestService.createRequest", () => {
  it("opens an approval request for a user and stores the commits on the folder's change", async () => {
    const { service, createRequestFromPolicy, insertWithCommits } = build();

    const result = await service.createRequest(
      { policyId: "pol-1", folderId: "f-1", actorType: ActorType.USER, actorId: "u-1", commits, commitMessage: "msg" },
      tx
    );

    expect(createRequestFromPolicy).toHaveBeenCalledWith(
      expect.objectContaining({
        projectId: "proj-1",
        organizationId: "org-1",
        requesterUserId: "u-1",
        requesterName: "A B",
        requesterEmail: "a@x.io",
        deferApproverNotification: true,
        tx
      })
    );
    expect(insertWithCommits).toHaveBeenCalledWith(
      expect.objectContaining({ approvalRequestId: "req-1", folderId: "f-1", commits, commitMessage: "msg" }),
      tx
    );
    expect(insertWithCommits.mock.calls[0][0].slug).toMatch(/^[A-Za-z0-9]{10}$/);
    expect(result.secretChangeId).toBe("sc-1");
  });

  it("records a machine identity as the requester", async () => {
    const { service, createRequestFromPolicy } = build();
    await service.createRequest(
      { policyId: "pol-1", folderId: "f-1", actorType: ActorType.IDENTITY, actorId: "i-1", commits },
      tx
    );
    expect(createRequestFromPolicy).toHaveBeenCalledWith(
      expect.objectContaining({ machineIdentityId: "i-1", requesterName: "ci-bot", requesterUserId: undefined })
    );
  });

  it("refuses an empty change and a missing policy", async () => {
    await expect(
      build().service.createRequest(
        { policyId: "pol-1", folderId: "f", actorType: ActorType.USER, actorId: "u-1", commits: [] },
        tx
      )
    ).rejects.toThrow(/at least one/i);
    await expect(
      build({ policy: undefined }).service.createRequest(
        { policyId: "x", folderId: "f", actorType: ActorType.USER, actorId: "u-1", commits },
        tx
      )
    ).rejects.toThrow(/policy/i);
  });

  it("requires the secret id and version on updates and deletes", async () => {
    await expect(
      build().service.createRequest(
        {
          policyId: "pol-1",
          folderId: "f",
          actorType: ActorType.USER,
          actorId: "u-1",
          commits: [{ op: SecretChangeCeOperation.Update, key: "A" }]
        },
        tx
      )
    ).rejects.toThrow(/secretId/);
  });
});
