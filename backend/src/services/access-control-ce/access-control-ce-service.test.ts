import { describe, expect, it, vi } from "vitest";

import { AccessScope } from "@app/db/schemas";
import { RuleViolationError } from "@app/domains/lib/errors";
import { Permission } from "@app/domains/platform/access-control/ce/module";
import { buildAccessControl } from "@app/domains/platform/access-control/ce/testing/build-access-control";
import {
  actorContext,
  actorOrg,
  userPrincipal
} from "@app/domains/platform/organizations/ce/testing/actor-context-fixture";
import { OrgPermissionActions, OrgPermissionSubjects } from "@app/domains/platform/organizations/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionSecretActions,
  ProjectPermissionSub
} from "@app/domains/platform/projects/ce/module";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";

import { accessControlCeServiceFactory } from "./access-control-ce-service";

type TDeps = Parameters<typeof accessControlCeServiceFactory>[0];

const fullProjectPermission = Permission.fromRules({
  rules: [
    { action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Role },
    { action: ProjectPermissionActions.Create, subject: ProjectPermissionSub.Role },
    { action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Role },
    { action: ProjectPermissionActions.Delete, subject: ProjectPermissionSub.Role },
    { action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Member },
    { action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Member },
    { action: ProjectPermissionActions.Read, subject: ProjectPermissionSub.Identity },
    { action: ProjectPermissionActions.Edit, subject: ProjectPermissionSub.Identity },
    {
      action: ProjectPermissionSecretActions.ReadValue,
      subject: ProjectPermissionSub.Secrets,
      conditions: { environment: "dev" }
    }
  ] as never
});

const fullOrgPermission = Permission.fromRules({
  rules: [
    { action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Groups },
    { action: OrgPermissionActions.Create, subject: OrgPermissionSubjects.Groups },
    { action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Groups },
    { action: OrgPermissionActions.Delete, subject: OrgPermissionSubjects.Groups },
    { action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Role },
    { action: OrgPermissionActions.Create, subject: OrgPermissionSubjects.Role },
    { action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Role },
    { action: OrgPermissionActions.Delete, subject: OrgPermissionSubjects.Role }
  ] as never
});

const emptyPermission = Permission.fromRules({ rules: [] as never });

const makeActor = (userId = "user-1", orgId = "org-1") =>
  actorContext({ principal: userPrincipal({ id: userId }), org: actorOrg({ id: orgId }) });

const makeDeps = ({
  projectPermission = fullProjectPermission,
  orgPermission = fullOrgPermission,
  existingRoleBySlug = null as Record<string, unknown> | null,
  roleUsageCount = 0,
  existingGroupBySlug = null as Record<string, unknown> | null,
  existingGroupByName = null as Record<string, unknown> | null,
  existingPrivilegeByName = null as Record<string, unknown> | null,
  existingGroupMember = false,
  memberExistsInOrg = true
} = {}) => {
  const createRole = vi.fn().mockImplementation(async (input: Record<string, unknown>) => ({
    id: "role-1",
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
    updatedAt: new Date("2026-01-01T00:00:00.000Z"),
    ...input
  }));
  const deleteRole = vi.fn().mockResolvedValue(true);
  const createGroup = vi.fn().mockImplementation(async (input: Record<string, unknown>) => ({
    id: "group-1",
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
    updatedAt: new Date("2026-01-01T00:00:00.000Z"),
    ...input
  }));
  const addGroupMember = vi.fn().mockResolvedValue({ id: "gm-1" });
  const createPrivilege = vi.fn().mockImplementation(async (input: Record<string, unknown>) => ({
    id: "priv-1",
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
    updatedAt: new Date("2026-01-01T00:00:00.000Z"),
    ...input
  }));

  const dal = {
    listProjectRoles: vi.fn().mockResolvedValue([]),
    findProjectRoleById: vi.fn().mockResolvedValue({
      id: "role-1",
      projectId: "proj-1",
      name: "Dev Reader",
      slug: "dev-reader",
      description: null,
      permissions: [[ProjectPermissionSecretActions.ReadValue, "secrets", { environment: "dev" }]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-01T00:00:00.000Z")
    }),
    findProjectRoleBySlug: vi.fn().mockResolvedValue(existingRoleBySlug),
    countRoleAssignments: vi.fn().mockResolvedValue(roleUsageCount),
    createProjectRole: createRole,
    updateProjectRole: vi.fn().mockImplementation(async (_id: string, data: Record<string, unknown>) => ({
      id: "role-1",
      projectId: "proj-1",
      name: "Updated",
      slug: "dev-reader",
      description: null,
      permissions: [["read", "secrets"]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-02T00:00:00.000Z"),
      ...data
    })),
    deleteProjectRole: deleteRole,
    listProjectRoleAssignments: vi.fn().mockResolvedValue([]),
    findProjectMembership: vi.fn().mockResolvedValue({ id: "mem-1" }),
    createProjectMembership: vi.fn().mockResolvedValue({ id: "mem-1" }),
    findMembershipCustomRole: vi.fn().mockResolvedValue(null),
    assignCustomRoleToMembership: vi.fn().mockResolvedValue({
      id: "assign-1",
      createdAt: new Date("2026-06-01T00:00:00.000Z")
    }),
    unassignCustomRoleFromMembership: vi.fn().mockResolvedValue(true),
    listOrgRoleAssignments: vi.fn().mockResolvedValue([]),
    findOrgMembership: vi.fn().mockResolvedValue({ id: "org-mem-1" }),
    createOrgMembership: vi.fn().mockResolvedValue({ id: "org-mem-1" }),
    listOrgRoles: vi.fn().mockResolvedValue([]),
    findOrgRoleById: vi.fn().mockResolvedValue({
      id: "org-role-1",
      orgId: "org-1",
      name: "Org Group Viewer",
      slug: "org-group-viewer",
      description: null,
      permissions: [["read", "groups"]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-01T00:00:00.000Z")
    }),
    findOrgRoleBySlug: vi.fn().mockResolvedValue(null),
    createOrgRole: createRole,
    updateOrgRole: vi.fn().mockImplementation(async (_id: string, data: Record<string, unknown>) => ({
      id: "org-role-1",
      orgId: "org-1",
      name: "Org Group Viewer",
      slug: "org-group-viewer",
      description: null,
      permissions: [["read", "groups"]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-02T00:00:00.000Z"),
      ...data
    })),
    deleteOrgRole: deleteRole,
    listGroupsByOrg: vi.fn().mockResolvedValue([]),
    findGroupById: vi.fn().mockResolvedValue({
      id: "group-1",
      orgId: "org-1",
      name: "Platform",
      slug: "platform",
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-01T00:00:00.000Z")
    }),
    findGroupBySlug: vi.fn().mockResolvedValue(existingGroupBySlug),
    findGroupByName: vi.fn().mockResolvedValue(existingGroupByName),
    createGroup,
    updateGroup: vi.fn().mockImplementation(async (_id: string, data: Record<string, unknown>) => ({
      id: "group-1",
      orgId: "org-1",
      name: "Platform",
      slug: "platform",
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-02T00:00:00.000Z"),
      ...data
    })),
    deleteGroup: vi.fn().mockResolvedValue(true),
    listGroupMembers: vi.fn().mockResolvedValue({ users: [], identities: [] }),
    isMemberInOrg: vi.fn().mockResolvedValue(memberExistsInOrg),
    isMemberInGroup: vi.fn().mockResolvedValue(existingGroupMember),
    addGroupMember,
    removeGroupMember: vi.fn().mockResolvedValue(true),
    listProjectPrivileges: vi.fn().mockResolvedValue([]),
    findProjectPrivilegeById: vi.fn().mockResolvedValue({
      id: "priv-1",
      projectId: "proj-1",
      name: "temp-prod-read",
      actorUserId: "user-2",
      actorIdentityId: null,
      isTemporary: false,
      temporaryMode: null,
      temporaryRange: null,
      temporaryAccessStartTime: null,
      temporaryAccessEndTime: null,
      permissions: [["read", "secrets"]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-01T00:00:00.000Z")
    }),
    findProjectPrivilegeByName: vi.fn().mockResolvedValue(existingPrivilegeByName),
    createProjectPrivilege: createPrivilege,
    updateProjectPrivilege: vi.fn().mockImplementation(async (_id: string, data: Record<string, unknown>) => ({
      id: "priv-1",
      projectId: "proj-1",
      name: "temp-prod-read",
      actorUserId: "user-2",
      actorIdentityId: null,
      isTemporary: false,
      temporaryMode: null,
      temporaryRange: null,
      temporaryAccessStartTime: null,
      temporaryAccessEndTime: null,
      permissions: [["read", "secrets"]],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      updatedAt: new Date("2026-01-02T00:00:00.000Z"),
      ...data
    })),
    deleteProjectPrivilege: vi.fn().mockResolvedValue(true)
  };

  const accessControl = buildAccessControl();
  const deps = {
    accessControlCeDAL: dal,
    roleService: accessControl.roleService,
    membershipService: accessControl.membershipService,
    privilegeService: accessControl.privilegeService,
    projectPermissionService: {
      getProjectPermission: vi.fn().mockResolvedValue(projectPermission)
    },
    orgPermissionService: {
      getOrgPermission: vi.fn().mockResolvedValue(orgPermission)
    }
  };

  return {
    service: accessControlCeServiceFactory(deps as unknown as TDeps),
    dal,
    createRole,
    deleteRole,
    createGroup,
    addGroupMember,
    createPrivilege,
    accessControl
  };
};

describe("accessControlCeService", () => {
  describe("project custom roles", () => {
    it("creates a custom role with packed CASL rules when authorized", async () => {
      const { service, accessControl } = makeDeps();

      const role = await service.createProjectRole({
        actor: makeActor(),
        projectId: "proj-1",
        name: "Dev Reader",
        slug: "dev-reader",
        description: "Reads dev secrets",
        permissions: [{ action: ProjectPermissionSecretActions.ReadValue, subject: "secrets", conditions: { environment: "dev" } }]
      });

      expect(await accessControl.roleService.findRoleBySlug({ projectId: "proj-1" }, "dev-reader")).not.toBeNull();
      expect(role.slug).toBe("dev-reader");
      expect(role.permissions).toEqual([
        {
          action: [ProjectPermissionSecretActions.ReadValue],
          subject: "secrets",
          conditions: { environment: "dev" },
          inverted: false
        }
      ]);
    });

    it("blocks privilege escalation when granting rules actor does not hold", async () => {
      const { service } = makeDeps();

      await expect(
        service.createProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          name: "Prod Destroyer",
          slug: "prod-destroyer",
          permissions: [{ action: "delete", subject: "secrets", conditions: { environment: "prod" } }]
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("rejects duplicate slug on custom role creation", async () => {
      const { service, accessControl } = makeDeps();
      await accessControl.seed.role({ owner: { projectId: "proj-1" }, slug: "dev-reader" });

      await expect(
        service.createProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          name: "Dev Reader",
          slug: "dev-reader",
          permissions: [{ action: ProjectPermissionSecretActions.ReadValue, subject: "secrets", conditions: { environment: "dev" } }]
        })
      ).rejects.toThrow(RuleViolationError);
    });

    it("refuses deleting a custom role that is currently assigned to memberships", async () => {
      const { service, accessControl } = makeDeps();
      const role = await accessControl.seed.role({ owner: { projectId: "proj-1" }, slug: "dev-reader" });
      await accessControl.seed.membership({
        scope: AccessScope.Project,
        orgId: "org-1",
        projectId: "proj-1",
        actor: { userId: "user-2" },
        roles: [{ role: "custom", customRoleId: role.id }]
      });

      await expect(
        service.deleteProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          roleId: role.id
        })
      ).rejects.toThrow(RuleViolationError);
      expect(await accessControl.roleService.findRoleById({ projectId: "proj-1" }, role.id)).not.toBeNull();
    });

    it("throws ForbiddenRequestError when actor lacks Role:Create permission", async () => {
      const { service } = makeDeps({ projectPermission: emptyPermission });

      await expect(
        service.createProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          name: "Dev Reader",
          slug: "dev-reader",
          permissions: [{ action: "read", subject: "secrets" }]
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("assigns and unassigns a custom role to a project user", async () => {
      const { service, accessControl } = makeDeps();
      const role = await accessControl.seed.role({ owner: { projectId: "proj-1" }, slug: "dev-reader" });
      await accessControl.seed.membership({
        scope: AccessScope.Organization,
        orgId: "org-1",
        actor: { userId: "user-2" }
      });

      const assignment = await service.assignProjectRole({
        actor: makeActor(),
        projectId: "proj-1",
        roleId: role.id,
        actorType: "user",
        actorId: "user-2",
        isTemporary: false
      });

      expect(assignment.roleSlug).toBe("dev-reader");
      expect(assignment.actorId).toBe("user-2");

      await expect(
        service.assignProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          roleId: role.id,
          actorType: "user",
          actorId: "user-2",
          isTemporary: false
        })
      ).rejects.toThrow(BadRequestError);

      const removed = await service.unassignProjectRole({
        actor: makeActor(),
        projectId: "proj-1",
        roleId: role.id,
        actorType: "user",
        actorId: "user-2"
      });
      expect(removed.removed).toBe(true);
    });

    it("rejects assigning a custom role to a user outside the organization", async () => {
      const { service, accessControl } = makeDeps({ memberExistsInOrg: false });
      const role = await accessControl.seed.role({ owner: { projectId: "proj-1" }, slug: "dev-reader" });

      await expect(
        service.assignProjectRole({
          actor: makeActor(),
          projectId: "proj-1",
          roleId: role.id,
          actorType: "user",
          actorId: "outsider",
          isTemporary: false
        })
      ).rejects.toThrow(NotFoundError);
    });
  });

  describe("organization custom roles", () => {
    it("creates and deletes an org custom role when authorized", async () => {
      const { service, accessControl } = makeDeps();

      const role = await service.createOrgRole({
        actor: makeActor(),
        name: "Org Group Viewer",
        slug: "org-group-viewer",
        permissions: [{ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Groups }]
      });

      expect(role.slug).toBe("org-group-viewer");

      await service.deleteOrgRole({ actor: makeActor(), roleId: role.id });
      expect(await accessControl.roleService.findRoleById({ orgId: "org-1" }, role.id)).toBeNull();
    });

    it("blocks org role privilege escalation", async () => {
      const { service } = makeDeps();

      await expect(
        service.createOrgRole({
          actor: makeActor(),
          name: "Super Billing",
          slug: "super-billing",
          permissions: [{ action: "manage", subject: "billing" }]
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });

    it("assigns and unassigns an org custom role to a group", async () => {
      const { service, accessControl } = makeDeps();
      const role = await accessControl.seed.role({ owner: { orgId: "org-1" }, slug: "org-group-viewer" });
      await accessControl.seed.membership({
        scope: AccessScope.Organization,
        orgId: "org-1",
        actor: { groupId: "group-1" }
      });

      const assigned = await service.assignOrgRole({
        actor: makeActor(),
        roleId: role.id,
        actorType: "group",
        actorId: "group-1",
        isTemporary: false
      });
      expect(assigned.roleSlug).toBe("org-group-viewer");

      const removed = await service.unassignOrgRole({
        actor: makeActor(),
        roleId: role.id,
        actorType: "group",
        actorId: "group-1"
      });
      expect(removed.removed).toBe(true);
    });
  });

  describe("organization groups", () => {
    it("creates a group in the actor's organization", async () => {
      const { service, createGroup } = makeDeps();

      const group = await service.createGroup({
        actor: makeActor(),
        name: "Platform Eng",
        slug: "platform-eng"
      });

      expect(createGroup).toHaveBeenCalledWith({
        orgId: "org-1",
        name: "Platform Eng",
        slug: "platform-eng"
      });
      expect(group.slug).toBe("platform-eng");
    });

    it("rejects duplicate group slug in the same org", async () => {
      const { service } = makeDeps({ existingGroupBySlug: { id: "g-1", slug: "platform-eng" } });

      await expect(
        service.createGroup({
          actor: makeActor(),
          name: "Platform Eng",
          slug: "platform-eng"
        })
      ).rejects.toThrow(BadRequestError);
    });

    it("rejects duplicate group name in the same org", async () => {
      const { service } = makeDeps({ existingGroupByName: { id: "g-1", name: "Platform Eng" } });

      await expect(
        service.createGroup({
          actor: makeActor(),
          name: "Platform Eng",
          slug: "platform-eng-2"
        })
      ).rejects.toThrow(BadRequestError);
    });

    it("rejects adding a member that does not belong to the organization", async () => {
      const { service } = makeDeps({ memberExistsInOrg: false });

      await expect(
        service.addGroupMember({
          actor: makeActor(),
          groupId: "group-1",
          memberType: "user",
          memberId: "outsider-user"
        })
      ).rejects.toThrow(NotFoundError);
    });

    it("rejects adding a member already in the group", async () => {
      const { service } = makeDeps({ existingGroupMember: true });

      await expect(
        service.addGroupMember({
          actor: makeActor(),
          groupId: "group-1",
          memberType: "user",
          memberId: "user-2"
        })
      ).rejects.toThrow(BadRequestError);
    });
  });

  describe("project additional privileges", () => {
    it("creates a temporary additional privilege with computed end time", async () => {
      const { service, accessControl } = makeDeps();
      const start = new Date("2026-06-01T00:00:00.000Z");

      const privilege = await service.createProjectPrivilege({
        actor: makeActor(),
        projectId: "proj-1",
        actorType: "user",
        actorId: "user-2",
        name: "temp-dev-read",
        isTemporary: true,
        temporaryRange: "2h",
        temporaryAccessStartTime: start,
        permissions: [{ action: ProjectPermissionSecretActions.ReadValue, subject: "secrets", conditions: { environment: "dev" } }]
      });

      expect(
        await accessControl.privilegeService.findPrivilegeById(privilege.id)
      ).not.toBeNull();
      expect(privilege.isTemporary).toBe(true);
      expect(privilege.temporaryAccessEndTime?.toISOString()).toBe("2026-06-01T02:00:00.000Z");
    });

    it("rejects duplicate privilege name for the same actor in a project", async () => {
      const { service } = makeDeps();
      const input = {
        actor: makeActor(),
        projectId: "proj-1",
        actorType: "user" as const,
        actorId: "user-2",
        name: "temp-dev-read",
        isTemporary: false,
        permissions: [{ action: ProjectPermissionSecretActions.ReadValue, subject: "secrets", conditions: { environment: "dev" } }]
      };
      await service.createProjectPrivilege(input);

      await expect(service.createProjectPrivilege(input)).rejects.toThrow(RuleViolationError);
    });

    it("rejects granting a privilege to an actor not in the organization", async () => {
      const { service } = makeDeps({ memberExistsInOrg: false });

      await expect(
        service.createProjectPrivilege({
          actor: makeActor(),
          projectId: "proj-1",
          actorType: "identity",
          actorId: "unknown-id",
          name: "temp-dev-read",
          isTemporary: false,
          permissions: [{ action: ProjectPermissionSecretActions.ReadValue, subject: "secrets", conditions: { environment: "dev" } }]
        })
      ).rejects.toThrow(NotFoundError);
    });

    it("rejects listing privileges when actor lacks both Member:Read and Identity:Read", async () => {
      const { service } = makeDeps({ projectPermission: emptyPermission });

      await expect(
        service.listProjectPrivileges({
          actor: makeActor(),
          projectId: "proj-1"
        })
      ).rejects.toThrow(ForbiddenRequestError);
    });
  });

  describe("evaluateProjectPermission", () => {
    it("returns allowed=true for permitted fields and allowed=false for denied fields", async () => {
      const { service } = makeDeps();

      const allowedRes = await service.evaluateProjectPermission({
        actor: makeActor(),
        projectId: "proj-1",
        action: ProjectPermissionSecretActions.ReadValue,
        subject: ProjectPermissionSub.Secrets,
        fields: { environment: "dev" }
      });
      expect(allowedRes.allowed).toBe(true);

      const deniedRes = await service.evaluateProjectPermission({
        actor: makeActor(),
        projectId: "proj-1",
        action: ProjectPermissionSecretActions.ReadValue,
        subject: ProjectPermissionSub.Secrets,
        fields: { environment: "prod" }
      });
      expect(deniedRes.allowed).toBe(false);
    });
  });
});
