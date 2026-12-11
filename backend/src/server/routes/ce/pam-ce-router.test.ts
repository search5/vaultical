import { describe, expect, it, vi } from "vitest";

import { registerPamCeV1Router, registerPamCeV4Router } from "./pam-ce-router";

const collectRoutes = async (registrar: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: Array<{ method: string | string[]; url: string }> = [];
  const fakeServer = {
    route: vi.fn((opts: { method: string | string[]; url: string }) => {
      routes.push({ method: opts.method, url: opts.url });
    })
  } as unknown as FastifyZodProvider;
  await registrar(fakeServer);
  return routes;
};

describe("pam-ce-router", () => {
  it("registers all Phase 1-4 PAM routes on v1 and v4", async () => {
    const v1 = await collectRoutes(registerPamCeV1Router);
    const v4 = await collectRoutes(registerPamCeV4Router);
    expect(v1.length).toBeGreaterThanOrEqual(36);
    expect(v4.length).toBe(v1.length - 3);
    const urls = v1.map((r) => r.url);
    expect(urls).toContain("/ws/ssh/:sessionId");
    expect(urls).toContain("/ws/rdp/:sessionId");
    expect(urls).toContain("/ws/tcp/:sessionId");
    expect(urls).toContain("/ws/rdp/:sessionId");
    expect(urls).toContain("/folders");
    expect(urls).toContain("/resources/:id/heartbeat");
    expect(urls).toContain("/accounts/:id/rotate");
    expect(urls).not.toContain("/access-requests/:id/approve");
    expect(urls).toContain("/accounts/:id/session-ticket");
    expect(urls).toContain("/sessions/:id/sql");
    expect(urls).toContain("/sessions/:id/recording");
    expect(urls).toContain("/web-proxy/:sessionId/*");
    expect(urls).toContain("/discovery/sources/:id/scan");
    expect(urls).toContain("/device-posture/policies");
    expect(urls).toContain("/reports/sessions");
  });
});
