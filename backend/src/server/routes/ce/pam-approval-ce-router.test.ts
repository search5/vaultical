import { describe, expect, it, vi } from "vitest";

import { registerPamApprovalCeV1Router, registerPamApprovalCeV4Router } from "./pam-approval-ce-router";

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

describe("pam-approval-ce-router", () => {
  it("registers policy and request routes on v1 and v4", async () => {
    for (const registrar of [registerPamApprovalCeV1Router, registerPamApprovalCeV4Router]) {
      const { fakeServer, handlers } = makeServer();
      // eslint-disable-next-line no-await-in-loop
      await registrar(fakeServer);
      expect([...handlers.keys()]).toEqual([
        "GET /policies",
        "POST /policies",
        "PATCH /policies/:policyId",
        "DELETE /policies/:policyId",
        "GET /requests",
        "POST /requests"
      ]);
    }
  });

  it("opens a request for the signed-in user", async () => {
    const audit = { accountId: "a", accountName: "root", ttlMinutes: 30, requesterName: "Ada", requesterEmail: "a@x.io" };
    const createRequest = vi.fn().mockResolvedValue({ request: { id: "r" }, audit });
    const record = vi.fn().mockResolvedValue(undefined);
    const { fakeServer, handlers } = makeServer({
      pamCeApproval: { createRequest },
      auditLogRecorderService: { record }
    });
    await registerPamApprovalCeV1Router(fakeServer);
    const actor = { id: "u" };
    const body = { accountId: "a", ttlMinutes: 30, justification: "why" };

    const result = await handlers.get("POST /requests")!({ actor, body });

    expect(createRequest).toHaveBeenCalledWith({ actor, ...body });
    expect(result).toEqual({ request: { id: "r" } });
    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-access-request-create",
        metadata: {
          requestId: "r",
          accountId: "a",
          accountName: "root",
          requesterName: "Ada",
          requesterEmail: "a@x.io",
          duration: "30m",
          accessType: "session",
          reason: "why"
        }
      }
    });
  });
});
