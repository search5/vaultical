import { describe, expect, it, vi } from "vitest";

import { registerSecretAccessCeV1Router, registerSecretAccessCeV4Router } from "./secret-access-ce-router";

type TRouteOpts = { method: string; url: string; handler: (req: unknown) => Promise<unknown> };

const makeServer = (services: Record<string, unknown> = {}) => {
  const handlers = new Map<string, TRouteOpts["handler"]>();
  const fakeServer = {
    route: vi.fn((opts: TRouteOpts) => {
      handlers.set(`${opts.method} ${opts.url}`, opts.handler);
    }),
    register: vi.fn(async (plugin: (srv: FastifyZodProvider) => Promise<void>) => {
      await plugin(fakeServer);
    }),
    services
  } as unknown as FastifyZodProvider;
  return { fakeServer, handlers };
};

describe("secret-access-ce-router", () => {
  it("registers policy and request routes on v1 and v4", async () => {
    for (const registrar of [registerSecretAccessCeV1Router, registerSecretAccessCeV4Router]) {
      const { fakeServer, handlers } = makeServer();
      // eslint-disable-next-line no-await-in-loop
      await registrar(fakeServer);
      expect([...handlers.keys()]).toEqual([
        "GET /projects/:projectId/policies",
        "POST /projects/:projectId/policies",
        "PATCH /policies/:policyId",
        "DELETE /policies/:policyId",
        "POST /projects/:projectId/requests"
      ]);
    }
  });

  it("passes the request actor and project to the service", async () => {
    const listPolicies = vi.fn().mockResolvedValue({ policies: [] });
    const { fakeServer, handlers } = makeServer({ secretAccessCe: { listPolicies } });
    await registerSecretAccessCeV4Router(fakeServer);
    const actor = { id: "u" };

    await handlers.get("GET /projects/:projectId/policies")!({ actor, params: { projectId: "p-1" } });

    expect(listPolicies).toHaveBeenCalledWith({ actor, projectId: "p-1" });
  });

  it("opens a request with the body's environment, path and justification", async () => {
    const createRequest = vi.fn().mockResolvedValue({ request: { id: "r" } });
    const { fakeServer, handlers } = makeServer({ secretAccessCe: { createRequest } });
    await registerSecretAccessCeV4Router(fakeServer);
    const actor = { id: "u" };
    const body = {
      environment: "prod",
      secretPath: "/",
      permissions: [],
      isTemporary: false,
      temporaryRange: null,
      justification: "why"
    };

    await handlers.get("POST /projects/:projectId/requests")!({ actor, params: { projectId: "p-1" }, body });

    expect(createRequest).toHaveBeenCalledWith({ actor, projectId: "p-1", ...body });
  });
});
