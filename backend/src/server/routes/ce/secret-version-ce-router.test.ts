import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { registerSecretVersionCeV1Router, registerSecretVersionCeV4Router } from "./secret-version-ce-router";

type TCapturedRoute = {
  method: string;
  url: string;
  schema: {
    params?: z.ZodTypeAny;
    querystring?: z.ZodTypeAny;
    body?: z.ZodTypeAny;
  };
  handler: (req: unknown) => Promise<unknown>;
};

const captureRoutes = async (registrar: (server: FastifyZodProvider) => Promise<void>) => {
  const routes: TCapturedRoute[] = [];
  const services = {
    auditLogRecorderService: {
      record: vi.fn().mockResolvedValue(undefined)
    },
    secret: {
      getSecretVersions: vi.fn().mockResolvedValue([]),
      redactSecretVersionValue: vi.fn().mockResolvedValue({
        projectId: "proj-1",
        environment: "dev",
        secretPath: "/",
        secretId: "sec-1",
        secretKey: "DB_PASS",
        secretVersion: {
          id: "11111111-1111-4111-8111-111111111111",
          version: 1,
          isRedacted: true,
          redactedAt: new Date("2026-01-01T00:00:00.000Z"),
          redactedByUserId: "22222222-2222-4222-8222-222222222222"
        }
      })
    },
    secretVersionCe: {
      diffSecretVersions: vi.fn().mockResolvedValue({ fromVersion: 1, toVersion: 2 }),
      rollbackSecretVersion: vi.fn().mockResolvedValue({
        secret: { id: "s1", version: 3, secretKey: "DB_PASS" },
        restoredFromVersion: 1,
        projectId: "proj-1",
        environment: "dev",
        secretPath: "/"
      }),
      getRetentionPolicy: vi.fn().mockResolvedValue({
        projectId: "proj-1",
        maxVersions: null,
        retentionDays: null,
        updatedAt: null
      }),
      upsertRetentionPolicy: vi.fn().mockResolvedValue({
        projectId: "proj-1",
        maxVersions: 10,
        retentionDays: 30,
        updatedAt: new Date("2026-01-01T00:00:00.000Z")
      }),
      rollbackPitrCommit: vi.fn().mockResolvedValue({
        restoredCount: 2,
        envSlug: "dev",
        secretPath: "/",
        scope: "folder",
        mode: "to_commit"
      })
    }
  };

  await registrar({
    route: (route: TCapturedRoute) => routes.push(route),
    services
  } as unknown as FastifyZodProvider);

  return { routes, services };
};

describe("registerSecretVersionCeV1Router", () => {
  it("registers all 7 CE v1 secret versioning endpoints", async () => {
    const { routes } = await captureRoutes(registerSecretVersionCeV1Router);

    expect(routes.map((r) => `${r.method} ${r.url}`)).toEqual([
      "GET /secret-versions/:secretId",
      "GET /secret-versions/:secretId/value/:version",
      "GET /secret-versions/:secretId/diff",
      "POST /secret-versions/:secretId/rollback",
      "DELETE /secret-versions/:versionId/redact-value",
      "GET /projects/:projectId/secret-version-retention",
      "PUT /projects/:projectId/secret-version-retention",
      "GET /projects/:projectId/pitr/commits",
      "GET /projects/:projectId/pitr/authors",
      "GET /projects/:projectId/pitr/commits/:commitId",
      "POST /projects/:projectId/pitr/commits/:commitId/rollback"
    ]);
  });

  it("validates retention policy bounds and accepts 24-char project IDs", async () => {
    const { routes } = await captureRoutes(registerSecretVersionCeV1Router);
    const route = routes.find((r) => r.method === "PUT" && r.url === "/projects/:projectId/secret-version-retention")!;

    expect(route.schema.params!.safeParse({ projectId: "507f1f77bcf86cd799439011" }).success).toBe(true);
    expect(route.schema.body!.safeParse({ maxVersions: 10, retentionDays: 90 }).success).toBe(true);
    expect(route.schema.body!.safeParse({ maxVersions: null, retentionDays: null }).success).toBe(true);
    expect(route.schema.body!.safeParse({ maxVersions: 0, retentionDays: null }).success).toBe(false);
    expect(route.schema.body!.safeParse({ maxVersions: 1001, retentionDays: null }).success).toBe(false);
    expect(route.schema.body!.safeParse({ maxVersions: null, retentionDays: 3651 }).success).toBe(false);
  });

  it("delegates rollback handler to secretVersionCe.rollbackSecretVersion", async () => {
    const { routes, services } = await captureRoutes(registerSecretVersionCeV1Router);
    const route = routes.find((r) => r.method === "POST" && r.url === "/secret-versions/:secretId/rollback")!;

    await route.handler({
      actor: { principal: { id: "u1" } },
      auditLogInfo: {},
      params: { secretId: "11111111-1111-4111-8111-111111111111" },
      body: { version: 1, allowRedacted: false }
    });

    expect(services.secretVersionCe.rollbackSecretVersion).toHaveBeenCalledWith({
      actor: { principal: { id: "u1" } },
      secretId: "11111111-1111-4111-8111-111111111111",
      version: 1,
      allowRedacted: false
    });
    expect(services.auditLogRecorderService.record).toHaveBeenCalledTimes(1);
    expect(services.auditLogRecorderService.record).toHaveBeenCalledWith(
      { principal: { id: "u1" } },
      expect.objectContaining({ event: expect.objectContaining({ type: "update-secret" }) })
    );
  });

  it("records audit logs on v4 redact and retention policy update", async () => {
    const { routes, services } = await captureRoutes(registerSecretVersionCeV4Router);
    const redactRoute = routes.find((r) => r.method === "DELETE" && r.url === "/secrets/versions/:versionId/redact-value")!;
    const retentionRoute = routes.find(
      (r) => r.method === "PUT" && r.url === "/projects/:projectId/secret-version-retention"
    )!;

    await redactRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { versionId: "11111111-1111-4111-8111-111111111111" }
    });

    await retentionRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { projectId: "proj-1" },
      body: { maxVersions: 10, retentionDays: 30 }
    });

    expect(services.auditLogRecorderService.record).toHaveBeenCalledTimes(2);
  });
});

describe("registerSecretVersionCeV4Router", () => {
  it("registers all 7 CE v4 public API endpoints", async () => {
    const { routes } = await captureRoutes(registerSecretVersionCeV4Router);

    expect(routes.map((r) => `${r.method} ${r.url}`)).toEqual([
      "GET /secrets/:secretId/versions",
      "GET /secrets/:secretId/versions/:version/value",
      "GET /secrets/:secretId/versions/diff",
      "POST /secrets/:secretId/versions/:version/rollback",
      "DELETE /secrets/versions/:versionId/redact-value",
      "GET /projects/:projectId/secret-version-retention",
      "PUT /projects/:projectId/secret-version-retention",
      "GET /projects/:projectId/pitr/commits",
      "GET /projects/:projectId/pitr/authors",
      "GET /projects/:projectId/pitr/commits/:commitId",
      "POST /projects/:projectId/pitr/commits/:commitId/rollback"
    ]);
  });

  it("delegates v4 diff and rollback handlers properly", async () => {
    const { routes, services } = await captureRoutes(registerSecretVersionCeV4Router);
    const diffRoute = routes.find((r) => r.method === "GET" && r.url === "/secrets/:secretId/versions/diff")!;
    const rollbackRoute = routes.find(
      (r) => r.method === "POST" && r.url === "/secrets/:secretId/versions/:version/rollback"
    )!;

    await diffRoute.handler({
      actor: { principal: { id: "id-1" } },
      params: { secretId: "11111111-1111-4111-8111-111111111111" },
      query: { fromVersion: 1, toVersion: 2 }
    });

    expect(services.secretVersionCe.diffSecretVersions).toHaveBeenCalledWith({
      actor: { principal: { id: "id-1" } },
      secretId: "11111111-1111-4111-8111-111111111111",
      fromVersion: 1,
      toVersion: 2
    });

    await rollbackRoute.handler({
      actor: { principal: { id: "id-1" } },
      auditLogInfo: {},
      params: { secretId: "11111111-1111-4111-8111-111111111111", version: 2 },
      body: { allowRedacted: true }
    });

    expect(services.secretVersionCe.rollbackSecretVersion).toHaveBeenCalledWith({
      actor: { principal: { id: "id-1" } },
      secretId: "11111111-1111-4111-8111-111111111111",
      version: 2,
      allowRedacted: true
    });
    expect(services.auditLogRecorderService.record).toHaveBeenCalledTimes(1);
  });

  it("records audit logs on v4 redact and retention policy update", async () => {
    const { routes, services } = await captureRoutes(registerSecretVersionCeV4Router);
    const redactRoute = routes.find((r) => r.method === "DELETE" && r.url === "/secrets/versions/:versionId/redact-value")!;
    const retentionRoute = routes.find(
      (r) => r.method === "PUT" && r.url === "/projects/:projectId/secret-version-retention"
    )!;

    await redactRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { versionId: "11111111-1111-4111-8111-111111111111" }
    });

    await retentionRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { projectId: "proj-1" },
      body: { maxVersions: 10, retentionDays: 30 }
    });

    expect(services.auditLogRecorderService.record).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["v1", registerSecretVersionCeV1Router],
    ["v4", registerSecretVersionCeV4Router]
  ])("records a dedicated retention event and the PITR rollback on %s", async (_name, registrar) => {
    const { routes, services } = await captureRoutes(registrar);
    const retention = routes.find((r) => r.method === "PUT" && r.url === "/projects/:projectId/secret-version-retention")!;
    const rollback = routes.find((r) => r.method === "POST" && r.url === "/projects/:projectId/pitr/commits/:commitId/rollback")!;
    const actor = { principal: { id: "u1" } };

    await retention.handler({ actor, params: { projectId: "proj-1" }, body: { maxVersions: 10, retentionDays: null } });
    await rollback.handler({ actor, params: { projectId: "proj-1", commitId: "c1" }, body: { mode: "to_commit" } });

    const events = services.auditLogRecorderService.record.mock.calls.map(
      ([, input]) => (input as { event: { type: string; metadata: unknown } }).event
    );
    expect(events[0]).toEqual({
      type: "ce-secret-version-retention-update",
      metadata: { maxVersions: 10, retentionDays: null }
    });
    expect(events[1]).toMatchObject({ type: "ce-pitr-rollback", metadata: { commitId: "c1", restoredCount: 2 } });
  });
});
