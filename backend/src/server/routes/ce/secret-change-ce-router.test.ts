import { describe, expect, it, vi } from "vitest";

import { registerSecretChangeCeV1Router, registerSecretChangeCeV4Router } from "./secret-change-ce-router";

type TRouteOpts = { method: string; url: string; handler: (req: unknown) => Promise<unknown> };

const makeServer = (services: Record<string, unknown> = {}) => {
  const handlers = new Map<string, TRouteOpts["handler"]>();
  const fakeServer = {
    route: vi.fn((opts: TRouteOpts) => {
      handlers.set(`${opts.method} ${opts.url}`, opts.handler);
    }),
    services
  } as unknown as FastifyZodProvider;
  return { fakeServer, handlers };
};

describe("secret-change-ce-router", () => {
  it("registers policy and merge routes on v1 and v4", async () => {
    for (const registrar of [registerSecretChangeCeV1Router, registerSecretChangeCeV4Router]) {
      const { fakeServer, handlers } = makeServer();
      // eslint-disable-next-line no-await-in-loop
      await registrar(fakeServer);
      expect([...handlers.keys()]).toEqual([
        "GET /projects/:projectId/policies",
        "POST /projects/:projectId/policies",
        "PATCH /policies/:policyId",
        "DELETE /policies/:policyId",
        "GET /requests/:requestId",
        "POST /requests/:requestId/merge"
      ]);
    }
  });

  it("merges inside one transaction with the request actor", async () => {
    const merge = vi.fn().mockResolvedValue({ secretChangeId: "sc-1", folderId: "f-1", slug: "ABC", projectId: "p-1" });
    const record = vi.fn().mockResolvedValue(undefined);
    const transaction = vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => fn("tx"));
    const { fakeServer, handlers } = makeServer({
      secretChangeCeMerge: { merge, transaction },
      auditLogRecorderService: { record }
    });
    await registerSecretChangeCeV4Router(fakeServer);
    const actor = { id: "u" };

    const result = await handlers.get("POST /requests/:requestId/merge")!({ actor, params: { requestId: "r-1" } });

    expect(merge).toHaveBeenCalledWith({ requestId: "r-1", actor }, "tx");
    expect(result).toEqual({ secretChangeId: "sc-1", folderId: "f-1" });
    const [, recorded] = record.mock.calls[0] as [unknown, { projectId: string; event: unknown }];
    expect(recorded).toEqual({
      projectId: "p-1",
      event: {
        type: "secret-approval-merged",
        metadata: { mergedBy: "u", secretApprovalRequestId: "r-1", secretApprovalRequestSlug: "ABC" }
      }
    });
  });
});
