import { describe, expect, it, vi } from "vitest";

import { authRateLimit } from "@app/server/config/rateLimiter";

import { registerLdapSsoCeV1Router } from "./ldap-sso-ce-router";
import { registerOAuth2SsoCeV1Router } from "./oauth2-sso-ce-router";
import { registerSamlSsoCeV1Router } from "./saml-sso-ce-router";

type TRoute = { method: string; url: string; onRequest?: unknown; config?: { rateLimit?: unknown } };

const capture = async (register: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: TRoute[] = [];
  const server = {
    route: vi.fn((opts: TRoute) => routes.push(opts)),
    register: vi.fn(async (plugin: (srv: FastifyZodProvider) => Promise<void>) => plugin(server)),
    services: {},
    addContentTypeParser: vi.fn(),
    hasContentTypeParser: vi.fn().mockReturnValue(true)
  } as unknown as FastifyZodProvider;
  await register(server);
  return routes;
};

describe.each([
  ["oauth2", registerOAuth2SsoCeV1Router],
  ["saml", registerSamlSsoCeV1Router],
  ["ldap", registerLdapSsoCeV1Router]
])("%s public SSO routes", (_name, register) => {
  it("use the login-only rate limit on every unauthenticated route", async () => {
    const routes = await capture(register);
    const publicRoutes = routes.filter((route) => !route.onRequest);
    expect(publicRoutes.length).toBeGreaterThan(0);
    publicRoutes.forEach((route) => {
      expect(route.config?.rateLimit, `${route.method} ${route.url}`).toBe(authRateLimit);
    });
  });
});
