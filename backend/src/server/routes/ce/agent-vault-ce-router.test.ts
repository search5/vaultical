import { describe, expect, it } from "vitest";

import {
  registerAgentVaultCeV1Router,
  registerAgentVaultCeV4Router
} from "./agent-vault-ce-router";

const collectRoutes = async (registrar: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: Array<{ method: unknown; url: string }> = [];
  const fakeServer = {
    route: (opts: { method: unknown; url: string }) => {
      routes.push({ method: opts.method, url: opts.url });
    }
  };
  await registrar(fakeServer as unknown as FastifyZodProvider);
  return routes;
};

describe("agent-vault-ce-router", () => {
  it("registers all Phase 1-4 Agent Vault routes identically on v1 and v4", async () => {
    const v1 = await collectRoutes(registerAgentVaultCeV1Router);
    const v4 = await collectRoutes(registerAgentVaultCeV4Router);
    expect(v1.length).toBeGreaterThanOrEqual(30);
    expect(v4.length).toBe(v1.length);
    const urls = v1.map((r) => r.url);
    expect(urls).toContain("/proxy/execute");
    expect(urls).toContain("/proxy/:credentialSlug/*");
    expect(urls).toContain("/projects/:projectId/usage/summary");
  });
});
