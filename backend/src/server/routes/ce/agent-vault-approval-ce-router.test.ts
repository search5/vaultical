import { describe, expect, it, vi } from "vitest";

import {
  registerAgentVaultApprovalCeV1Router,
  registerAgentVaultApprovalCeV4Router
} from "./agent-vault-approval-ce-router";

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

describe("agent-vault-approval-ce-router", () => {
  it("registers the policy routes on v1 and v4", async () => {
    for (const registrar of [registerAgentVaultApprovalCeV1Router, registerAgentVaultApprovalCeV4Router]) {
      const { fakeServer, handlers } = makeServer();
      // eslint-disable-next-line no-await-in-loop
      await registrar(fakeServer);
      expect([...handlers.keys()]).toEqual([
        "GET /projects/:projectId/policies",
        "POST /projects/:projectId/policies",
        "PATCH /policies/:policyId",
        "DELETE /policies/:policyId"
      ]);
    }
  });

  it("creates a policy for the project in the path", async () => {
    const createPolicy = vi.fn().mockResolvedValue({ policy: { id: "p" } });
    const { fakeServer, handlers } = makeServer({ agentVaultCeApproval: { createPolicy } });
    await registerAgentVaultApprovalCeV1Router(fakeServer);
    const actor = { id: "u" };
    const body = {
      name: "n",
      hookId: "h",
      steps: [],
      constraints: { allowedSelfApprovals: false, grantTtlMinutes: 30 }
    };

    await handlers.get("POST /projects/:projectId/policies")!({ actor, params: { projectId: "proj" }, body });

    expect(createPolicy).toHaveBeenCalledWith({ actor, projectId: "proj", ...body });
  });
});
