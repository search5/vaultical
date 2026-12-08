import { describe, expect, it, vi } from "vitest";

import { registerScimCeV1Router, registerScimCeV4Router } from "./scim-ce-router";

const collectRoutes = async (registrar: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: Array<{ method: string; url: string }> = [];
  const fakeServer = {
    route: vi.fn((opts: { method: string; url: string }) => {
      routes.push({ method: opts.method, url: opts.url });
    }),
    register: vi.fn(async (plugin: (srv: FastifyZodProvider) => Promise<void>) => {
      await plugin(fakeServer);
    })
  } as unknown as FastifyZodProvider;

  await registrar(fakeServer);
  return routes;
};

describe("scim-ce-router", () => {
  it("registers all v1 management and SCIM 2.0 protocol routes", async () => {
    const routes = await collectRoutes(registerScimCeV1Router);
    expect(routes).toEqual([
      { method: "GET", url: "/tokens" },
      { method: "POST", url: "/tokens" },
      { method: "DELETE", url: "/tokens/:tokenId" },
      { method: "GET", url: "/events" },
      { method: "GET", url: "/v2/ServiceProviderConfig" },
      { method: "GET", url: "/v2/ResourceTypes" },
      { method: "GET", url: "/v2/Schemas" },
      { method: "GET", url: "/v2/Users" },
      { method: "GET", url: "/v2/Users/:id" },
      { method: "POST", url: "/v2/Users" },
      { method: "PUT", url: "/v2/Users/:id" },
      { method: "PATCH", url: "/v2/Users/:id" },
      { method: "DELETE", url: "/v2/Users/:id" },
      { method: "GET", url: "/v2/Groups" },
      { method: "GET", url: "/v2/Groups/:id" },
      { method: "POST", url: "/v2/Groups" },
      { method: "PUT", url: "/v2/Groups/:id" },
      { method: "PATCH", url: "/v2/Groups/:id" },
      { method: "DELETE", url: "/v2/Groups/:id" }
    ]);
  });

  it("registers all v4 management routes", async () => {
    const routes = await collectRoutes(registerScimCeV4Router);
    expect(routes).toEqual([
      { method: "GET", url: "/tokens" },
      { method: "POST", url: "/tokens" },
      { method: "DELETE", url: "/tokens/:tokenId" },
      { method: "GET", url: "/events" }
    ]);
  });
});
