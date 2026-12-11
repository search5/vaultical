import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { registerAccessControlCeV1Router, registerAccessControlCeV4Router } from "./access-control-ce-router";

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
    auditLog: {
      createAuditLog: vi.fn().mockResolvedValue(undefined)
    },
    auditLogRecorderService: {
      record: vi.fn().mockResolvedValue(undefined)
    },
    accessControlCe: {
      listProjectRoles: vi.fn().mockResolvedValue([]),
      createProjectRole: vi.fn().mockResolvedValue({
        id: "11111111-1111-4111-8111-111111111111",
        projectId: "proj-1",
        name: "Dev Reader",
        slug: "dev-reader",
        description: null,
        permissions: [],
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        updatedAt: new Date("2026-01-01T00:00:00.000Z")
      }),
      updateProjectRole: vi.fn().mockResolvedValue({ id: "11111111-1111-4111-8111-111111111111" }),
      deleteProjectRole: vi.fn().mockResolvedValue({ id: "11111111-1111-4111-8111-111111111111" }),
      listOrgRoles: vi.fn().mockResolvedValue([]),
      createOrgRole: vi.fn().mockResolvedValue({ id: "11111111-1111-4111-8111-111111111111" }),
      updateOrgRole: vi.fn().mockResolvedValue({ id: "11111111-1111-4111-8111-111111111111" }),
      deleteOrgRole: vi.fn().mockResolvedValue({ id: "11111111-1111-4111-8111-111111111111" }),
      listGroups: vi.fn().mockResolvedValue([]),
      createGroup: vi.fn().mockResolvedValue({
        id: "22222222-2222-4222-8222-222222222222",
        orgId: "org-1",
        name: "Platform",
        slug: "platform",
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        updatedAt: new Date("2026-01-01T00:00:00.000Z")
      }),
      updateGroup: vi.fn().mockResolvedValue({ id: "22222222-2222-4222-8222-222222222222", name: "Platform", slug: "platform" }),
      deleteGroup: vi.fn().mockResolvedValue({ id: "22222222-2222-4222-8222-222222222222", name: "Platform" }),
      listGroupMembers: vi.fn().mockResolvedValue({ users: [], identities: [] }),
      addGroupMember: vi.fn().mockResolvedValue({
        id: "33333333-3333-4333-8333-333333333333",
        groupName: "Platform",
        groupSlug: "platform"
      }),
      removeGroupMember: vi.fn().mockResolvedValue({
        removed: true,
        groupName: "Platform",
        groupSlug: "platform"
      }),
      listProjectPrivileges: vi.fn().mockResolvedValue([]),
      createProjectPrivilege: vi.fn().mockResolvedValue({ id: "44444444-4444-4444-8444-444444444444" }),
      updateProjectPrivilege: vi.fn().mockResolvedValue({ id: "44444444-4444-4444-8444-444444444444" }),
      deleteProjectPrivilege: vi.fn().mockResolvedValue({ id: "44444444-4444-4444-8444-444444444444" }),
      evaluateProjectPermission: vi.fn().mockResolvedValue({
        allowed: true,
        action: "read",
        subject: "secrets",
        fields: { environment: "dev" },
        reason: "allowed"
      })
    }
  };

  await registrar({
    route: (route: TCapturedRoute) => routes.push(route),
    services
  } as unknown as FastifyZodProvider);

  return { routes, services };
};

describe("accessControlCeRouter", () => {
  it("registers all 26 endpoints on both v1 and v4", async () => {
    const { routes: v1Routes } = await captureRoutes(registerAccessControlCeV1Router);
    const { routes: v4Routes } = await captureRoutes(registerAccessControlCeV4Router);

    expect(v1Routes).toHaveLength(39);
    expect(v4Routes).toHaveLength(39);
    expect(v1Routes.map((r) => `${r.method} ${r.url}`)).toEqual(v4Routes.map((r) => `${r.method} ${r.url}`));
  });

  it("validates custom role input schema and 24-char projectId", async () => {
    const { routes } = await captureRoutes(registerAccessControlCeV1Router);
    const createRoleRoute = routes.find((r) => r.method === "POST" && r.url === "/projects/:projectId/roles")!;

    expect(createRoleRoute.schema.params!.safeParse({ projectId: "507f1f77bcf86cd799439011" }).success).toBe(true);
    expect(
      createRoleRoute.schema.body!.safeParse({
        name: "Dev Reader",
        slug: "dev-reader",
        permissions: [{ action: "read", subject: "secrets" }]
      }).success
    ).toBe(true);
    expect(
      createRoleRoute.schema.body!.safeParse({
        name: "Empty Rules",
        slug: "empty",
        permissions: []
      }).success
    ).toBe(false);
  });

  it("delegates handlers and writes audit logs for role and group mutations", async () => {
    const { routes, services } = await captureRoutes(registerAccessControlCeV4Router);
    const createRoleRoute = routes.find((r) => r.method === "POST" && r.url === "/projects/:projectId/roles")!;
    const createGroupRoute = routes.find((r) => r.method === "POST" && r.url === "/groups")!;
    const evalRoute = routes.find((r) => r.method === "POST" && r.url === "/projects/:projectId/evaluate")!;

    await createRoleRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { projectId: "proj-1" },
      body: { name: "Dev Reader", slug: "dev-reader", permissions: [{ action: "read", subject: "secrets" }] }
    });

    await createGroupRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      body: { name: "Platform", slug: "platform" }
    });

    const evalRes = await evalRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      params: { projectId: "proj-1" },
      body: { action: "read", subject: "secrets", fields: { environment: "dev" } }
    });

    const addMemberRoute = routes.find((r) => r.method === "POST" && r.url === "/groups/:groupId/members")!;
    const removeMemberRoute = routes.find(
      (r) => r.method === "DELETE" && r.url === "/groups/:groupId/members/:memberType/:memberId"
    )!;

    await addMemberRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: { groupId: "22222222-2222-4222-8222-222222222222" },
      body: { memberType: "user", memberId: "33333333-3333-4333-8333-333333333333" }
    });

    await removeMemberRoute.handler({
      actor: { principal: { id: "u1" }, orgId: "org-1" },
      auditLogInfo: {},
      params: {
        groupId: "22222222-2222-4222-8222-222222222222",
        memberType: "user",
        memberId: "33333333-3333-4333-8333-333333333333"
      }
    });

    expect(services.auditLogRecorderService.record).toHaveBeenCalledTimes(4);
    expect(services.auditLogRecorderService.record).toHaveBeenCalledWith(
      expect.objectContaining({ orgId: "org-1" }),
      {
        event: {
          type: "create-project-role",
          metadata: expect.objectContaining({ slug: "dev-reader", name: "Dev Reader" })
        },
        projectId: "proj-1"
      }
    );
    expect(services.auditLog.createAuditLog).not.toHaveBeenCalled();
    expect(evalRes).toMatchObject({ allowed: true });
  });
});
