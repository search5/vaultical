import { describe, expect, it, vi } from "vitest";

import { registerLdapSsoCeV1Router, registerLdapSsoCeV4Router } from "./ldap-sso-ce-router";

const collectRoutes = async (registrar: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: Array<{ method: string; url: string }> = [];
  const fakeServer = {
    route: vi.fn((opts: { method: string; url: string }) => {
      routes.push({ method: opts.method, url: opts.url });
    })
  } as unknown as FastifyZodProvider;

  await registrar(fakeServer);
  return routes;
};

describe("ldap-sso-ce-router", () => {
  it("registers all v1 management and public routes", async () => {
    const routes = await collectRoutes(registerLdapSsoCeV1Router);
    expect(routes).toEqual([
      { method: "GET", url: "/config" },
      { method: "PUT", url: "/config" },
      { method: "DELETE", url: "/config" },
      { method: "POST", url: "/config/test-connection" },
      { method: "POST", url: "/config/sync-now" },
      { method: "GET", url: "/resolve" },
      { method: "POST", url: "/login" }
    ]);
  });

  it("registers all v4 management routes", async () => {
    const routes = await collectRoutes(registerLdapSsoCeV4Router);
    expect(routes).toEqual([
      { method: "GET", url: "/config" },
      { method: "PUT", url: "/config" },
      { method: "DELETE", url: "/config" },
      { method: "POST", url: "/config/test-connection" },
      { method: "POST", url: "/config/sync-now" }
    ]);
  });
});
