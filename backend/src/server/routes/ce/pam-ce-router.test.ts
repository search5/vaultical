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

describe("pam-ce-router audit logging", () => {
  type THandler = (req: unknown, reply?: unknown) => Promise<unknown>;

  const setup = async () => {
    const handlers = new Map<string, THandler>();
    const record = vi.fn().mockResolvedValue(undefined);
    const pamCe = {
      createResource: vi.fn().mockResolvedValue({ id: "res-1", resourceType: "postgres", name: "prod-db" }),
      rotateAccount: vi.fn().mockResolvedValue({ account: { id: "acc-1", name: "root", resourceId: "res-1" } }),
      issueSessionTicket: vi.fn().mockResolvedValue({ session: { id: "sess-1", accountId: "acc-1" }, ticket: "t" }),
      terminateSession: vi.fn().mockResolvedValue({ id: "sess-1", accountId: "acc-1" }),
      describeAccount: vi.fn().mockResolvedValue({ name: "root", resourceType: "postgres" }),
      createAccount: vi
        .fn()
        .mockResolvedValue({ id: "acc-1", resourceId: "res-1", name: "root", username: "postgres" }),
      updateAccount: vi
        .fn()
        .mockResolvedValue({ id: "acc-1", resourceId: "res-1", name: "root2", username: "postgres" }),
      deleteAccount: vi.fn().mockResolvedValue({ deleted: true, name: "root2" }),
      createFolder: vi.fn().mockResolvedValue({ id: "fol-1", name: "prod", description: null }),
      updateFolder: vi.fn().mockResolvedValue({ id: "fol-1", name: "prod2", description: "d" }),
      deleteFolder: vi.fn().mockResolvedValue({ deleted: true, name: "prod2" }),
      createTemplate: vi.fn().mockResolvedValue({ id: "tpl-1", name: "pg", resourceType: "postgres" }),
      updateTemplate: vi.fn().mockResolvedValue({ id: "tpl-1", name: "pg2", resourceType: "postgres" }),
      deleteTemplate: vi.fn().mockResolvedValue({ deleted: true, name: "pg2" }),
      importDiscoveredAsset: vi.fn().mockResolvedValue({
        resource: { id: "res-9", name: "db-1", folderId: null },
        asset: { id: "asset-1", sourceId: "src-1" }
      }),
      createDiscoverySource: vi.fn().mockResolvedValue({ id: "src-1", name: "aws-prod", provider: "aws" }),
      deleteDiscoverySource: vi.fn().mockResolvedValue({ deleted: true, provider: "aws" }),
      scanDiscoverySource: vi
        .fn()
        .mockResolvedValue({ provider: "aws", scannedCount: 5, discovered: [{ id: "a" }, { id: "b" }] })
    };
    const fakeServer = {
      route: vi.fn((opts: { method: string | string[]; url: string; handler: THandler }) => {
        const methods = Array.isArray(opts.method) ? opts.method : [opts.method];
        methods.forEach((m) => handlers.set(`${m} ${opts.url}`, opts.handler));
      }),
      services: { pamCe, auditLogRecorderService: { record } }
    } as unknown as FastifyZodProvider;
    await registerPamCeV1Router(fakeServer);
    return { handlers, record, pamCe };
  };

  const actor = { id: "user-1", org: { id: "org-1" } };

  it("records a resource creation as a CE event", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /resources")!({ actor, body: {} });
    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "ce-pam-resource-create",
        metadata: { resourceId: "res-1", resourceType: "postgres", name: "prod-db" }
      }
    });
  });

  it("records a credential rotation with the manual flag", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /accounts/:id/rotate")!({ actor, params: { id: "acc-1" }, body: undefined });
    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-account-rotate-credentials",
        metadata: {
          accountId: "acc-1",
          accountName: "root",
          accountType: "postgres",
          rotationStatus: "success",
          manual: true
        }
      }
    });
  });

  it("records the start of a session when its ticket is issued", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /accounts/:id/session-ticket")!({
      actor,
      params: { id: "acc-1" },
      body: {},
      realIp: "1.2.3.4"
    });
    expect(record).toHaveBeenCalledWith(actor, {
      event: { type: "pam-session-start", metadata: { sessionId: "sess-1", accountId: "acc-1", accountName: "root" } }
    });
  });

  it("records an admin terminating a session", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /sessions/:id/terminate")!({ actor, params: { id: "sess-1" } });
    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-session-terminate",
        metadata: { sessionId: "sess-1", accountId: "acc-1", accountName: "root" }
      }
    });
  });

  it("records folder changes", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /folders")!({ actor, body: {} });
    await handlers.get("PATCH /folders/:id")!({ actor, params: { id: "fol-1" }, body: { name: "prod2" } });
    await handlers.get("DELETE /folders/:id")!({ actor, params: { id: "fol-1" } });
    expect(record.mock.calls.map(([, input]) => (input as { event: { type: string } }).event)).toEqual([
      { type: "pam-folder-create", metadata: { folderId: "fol-1", name: "prod", description: null } },
      { type: "pam-folder-update", metadata: { folderId: "fol-1", name: "prod2", description: "d" } },
      { type: "pam-folder-delete", metadata: { folderId: "fol-1", folderName: "prod2" } }
    ]);
  });

  it("records template changes", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /templates")!({ actor, body: {} });
    await handlers.get("PATCH /templates/:id")!({ actor, params: { id: "tpl-1" }, body: { name: "pg2" } });
    await handlers.get("DELETE /templates/:id")!({ actor, params: { id: "tpl-1" } });
    expect(record.mock.calls.map(([, input]) => (input as { event: { type: string } }).event)).toEqual([
      { type: "pam-account-template-create", metadata: { templateId: "tpl-1", name: "pg", accountType: "postgres" } },
      { type: "pam-account-template-update", metadata: { templateId: "tpl-1", name: "pg2" } },
      { type: "pam-account-template-delete", metadata: { templateId: "tpl-1", name: "pg2" } }
    ]);
  });

  it("records account changes as CE events", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /accounts")!({ actor, body: {} });
    await handlers.get("PATCH /accounts/:id")!({ actor, params: { id: "acc-1" }, body: { name: "root2" } });
    await handlers.get("DELETE /accounts/:id")!({ actor, params: { id: "acc-1" } });
    expect(record.mock.calls.map(([, input]) => (input as { event: { type: string } }).event)).toEqual([
      {
        type: "ce-pam-account-create",
        metadata: { accountId: "acc-1", resourceId: "res-1", name: "root", username: "postgres" }
      },
      { type: "ce-pam-account-update", metadata: { accountId: "acc-1", resourceId: "res-1", name: "root2" } },
      { type: "ce-pam-account-delete", metadata: { accountId: "acc-1", name: "root2" } }
    ]);
  });
  it("records the creation, scan and deletion of a discovery source", async () => {
    const { handlers, record } = await setup();
    await handlers.get("POST /discovery/sources")!({ actor, body: {} });
    await handlers.get("POST /discovery/sources/:id/scan")!({ actor, params: { id: "src-1" } });
    await handlers.get("DELETE /discovery/sources/:id")!({ actor, params: { id: "src-1" } });

    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-discovery-source-create",
        metadata: { sourceId: "src-1", discoveryType: "aws", name: "aws-prod" }
      }
    });
    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-discovery-scan",
        metadata: { sourceId: "src-1", discoveryType: "aws", status: "success", triggeredBy: "manual", discoveredCount: 2 }
      }
    });
    expect(record).toHaveBeenCalledWith(actor, {
      event: { type: "pam-discovery-source-delete", metadata: { sourceId: "src-1", discoveryType: "aws" } }
    });
  });
  it("records the import of a discovered asset", async () => {
    const { handlers, record } = await setup();
    const result = await handlers.get("POST /discovery/assets/:id/import")!({
      actor,
      params: { id: "asset-1" },
      body: undefined
    });

    expect(record).toHaveBeenCalledWith(actor, {
      event: {
        type: "pam-discovered-account-import",
        metadata: {
          sourceId: "src-1",
          importedCount: 1,
          importedAccounts: [{ discoveredAccountId: "asset-1", name: "db-1" }]
        }
      }
    });
    expect(result).toEqual({
      resource: { id: "res-9", name: "db-1", folderId: null },
      asset: { id: "asset-1", sourceId: "src-1" }
    });
  });
});
