import { describe, expect, it, vi } from "vitest";

import { registerSamlSsoCeV1Router, registerSamlSsoCeV4Router } from "./saml-sso-ce-router";

type TCapturedRoute = {
  method: string;
  url: string;
  handler: (...args: unknown[]) => Promise<unknown>;
};

const captureRoutes = async (registerFn: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: TCapturedRoute[] = [];
  const record = vi.fn().mockResolvedValue(undefined);
  const samlSsoCe = {
    getConfig: vi.fn().mockResolvedValue(null),
    upsertConfig: vi.fn().mockResolvedValue({
      id: "00000000-0000-4000-8000-000000000001",
      orgId: "00000000-0000-4000-8000-000000000002",
      isActive: true,
      displayName: "Corp SAML",
      entryPoint: "https://idp.example.com/sso",
      issuer: "https://app.example.com/saml",
      idpIssuer: null,
      hasIdpCert: true,
      certFingerprint: "AA:BB",
      certNotAfter: new Date(),
      emailAttribute: "email",
      firstNameAttribute: "firstName",
      lastNameAttribute: "lastName",
      groupsAttribute: "groups",
      allowedEmailDomains: null,
      manageGroupMemberships: false,
      allowIdpInitiated: false,
      wantAssertionsSigned: true,
      createdAt: new Date(),
      updatedAt: new Date()
    }),
    deleteConfig: vi.fn().mockResolvedValue({ deleted: true }),
    resolvePublicProvider: vi.fn().mockResolvedValue({
      enabled: true,
      orgSlug: "acme",
      displayName: "Corp SAML"
    }),
    getSpMetadata: vi.fn().mockResolvedValue("<EntityDescriptor/>"),
    initiateLogin: vi.fn().mockResolvedValue({ authorizeUrl: "https://idp.example.com/sso?SAMLRequest=abc" }),
    handleAcsCallback: vi.fn().mockResolvedValue({
      orgId: "00000000-0000-4000-8000-000000000002",
      orgSlug: "acme",
      user: { id: "u-1", email: "alice@example.com", firstName: "Alice", lastName: "Doe" },
      tokens: { access: "acc", refresh: "ref" }
    })
  };

  const fakeServer = {
    route: (opts: TCapturedRoute) => {
      routes.push(opts);
    },
    services: {
      samlSsoCe,
      auditLogRecorderService: { record }
    }
  } as unknown as FastifyZodProvider;

  await registerFn(fakeServer);
  return { routes, samlSsoCe, record };
};

describe("samlSsoCeRouter", () => {
  it("registers 7 routes on v1 (3 management + 4 public) and 3 management routes on v4", async () => {
    const { routes: v1Routes } = await captureRoutes(registerSamlSsoCeV1Router);
    const { routes: v4Routes } = await captureRoutes(registerSamlSsoCeV4Router);

    expect(v1Routes).toHaveLength(7);
    expect(v4Routes).toHaveLength(3);
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /resolve");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /metadata/:orgSlug");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("GET /login/:orgSlug");
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toContain("POST /acs/:orgSlug");
  });

  it("writes audit log on config upsert and delete", async () => {
    const { routes, record } = await captureRoutes(registerSamlSsoCeV1Router);
    const putRoute = routes.find((r) => r.method === "PUT" && r.url === "/config")!;
    const delRoute = routes.find((r) => r.method === "DELETE" && r.url === "/config")!;

    await putRoute.handler({
      actor: { orgId: "org-1" },
      auditLogInfo: {},
      body: { entryPoint: "https://idp.example.com/sso", issuer: "https://app.example.com/saml" }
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
