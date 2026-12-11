import { describe, expect, it, vi } from "vitest";

import { registerOAuth2SsoCeV1Router, registerOAuth2SsoCeV4Router } from "./oauth2-sso-ce-router";

type TCapturedRoute = {
  method: string;
  url: string;
  handler: (...args: unknown[]) => Promise<unknown>;
};

const captureRoutes = async (registerFn: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: TCapturedRoute[] = [];
  const record = vi.fn().mockResolvedValue(undefined);
  const oauth2SsoCe = {
    getConfig: vi.fn().mockResolvedValue(null),
    upsertConfig: vi.fn().mockResolvedValue({
      id: "00000000-0000-4000-8000-000000000001",
      orgId: "00000000-0000-4000-8000-000000000002",
      protocolMode: "oidc",
      configurationType: "discovery",
      isActive: true,
      displayName: "Corp SSO",
      discoveryUrl: "https://idp.example.com/.well-known/openid-configuration",
      issuer: null,
      authorizationEndpoint: null,
      tokenEndpoint: null,
      userinfoEndpoint: null,
      jwksUri: null,
      clientId: "cid-1",
      hasClientSecret: true,
      scopes: "openid email profile",
      emailClaim: "email",
      nameClaim: "name",
      groupsClaim: "groups",
      allowedEmailDomains: null,
      manageGroupMemberships: false,
      usePkce: true,
      createdAt: new Date(),
      updatedAt: new Date()
    }),
    deleteConfig: vi.fn().mockResolvedValue({ deleted: true }),
    testDiscovery: vi.fn().mockResolvedValue({
      issuer: "https://idp.example.com",
      authorizationEndpoint: "https://idp.example.com/auth",
      tokenEndpoint: "https://idp.example.com/token",
      userinfoEndpoint: "https://idp.example.com/userinfo",
      jwksUri: "https://idp.example.com/jwks"
    }),
    getPublicProvider: vi.fn().mockResolvedValue({
      enabled: true,
      displayName: "Corp SSO",
      protocolMode: "oidc"
    }),
    resolvePublicProvider: vi.fn().mockResolvedValue({
      enabled: true,
      orgSlug: "acme",
      displayName: "Corp SSO",
      protocolMode: "oidc"
    }),
    initiateLogin: vi.fn().mockResolvedValue({
      authorizationUrl: "https://idp.example.com/auth?state=s1",
      state: "s1"
    }),
    handleCallback: vi.fn().mockResolvedValue({
      orgId: "00000000-0000-4000-8000-000000000002",
      orgSlug: "acme",
      protocolMode: "oidc",
      user: { id: "u-1", email: "alice@example.com", firstName: "Alice", lastName: "Doe" },
      tokens: { access: "acc", refresh: "ref" }
    })
  };

  const fakeServer = {
    route: (opts: TCapturedRoute) => {
      routes.push(opts);
    },
    services: {
      oauth2SsoCe,
      auditLogRecorderService: { record }
    }
  } as unknown as FastifyZodProvider;

  await registerFn(fakeServer);
  return { routes, oauth2SsoCe, record };
};

describe("oauth2SsoCeRouter", () => {
  it("registers 8 routes on v1 (4 management + 4 public) and 4 management routes on v4", async () => {
    const { routes: v1Routes } = await captureRoutes(registerOAuth2SsoCeV1Router);
    const { routes: v4Routes } = await captureRoutes(registerOAuth2SsoCeV4Router);

    expect(v1Routes).toHaveLength(8);
    expect(v4Routes).toHaveLength(4);
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /login/:orgSlug");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /callback");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /providers/:orgSlug");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /resolve");
  });

  it("writes audit log on config upsert and delete", async () => {
    const { routes, record } = await captureRoutes(registerOAuth2SsoCeV1Router);
    const putRoute = routes.find((r) => r.method === "PUT" && r.url === "/config")!;
    const delRoute = routes.find((r) => r.method === "DELETE" && r.url === "/config")!;

    await putRoute.handler({
      actor: { orgId: "org-1" },
      auditLogInfo: {},
      body: { clientId: "cid-1" }
    });
    await delRoute.handler({
      actor: { orgId: "org-1" },
      auditLogInfo: {}
    });

    expect(record).toHaveBeenCalledTimes(2);
    expect(record.mock.calls.map(([, input]) => (input as { event: { type: string } }).event.type)).toEqual([
      "ce-sso-config-upsert",
      "ce-sso-config-delete"
    ]);
  });
});
