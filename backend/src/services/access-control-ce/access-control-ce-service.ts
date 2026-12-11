import { packRules } from "@casl/ability/extra";

import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import {
  ProjectPermissionActions,
  ProjectPermissionSub,
  TProjectPermissionService
} from "@app/domains/platform/projects/ce/module";
import { AccessScope } from "@app/db/schemas";
import { ActorType } from "@app/lib/auth/actor-types";
import { Actor, TActorContext } from "@app/domains/lib/actor-context";
import { TMembershipService, TPrivilegeService, TRoleService } from "@app/domains/platform/access-control/ce/module";
import { unpackPermissions } from "@app/lib/casl/permission-schemas";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";

import { TAccessControlCeDALFactory } from "./access-control-ce-dal";
import {
  normalizeGroupSlug,
  TCePermissionRule,
  validateCustomRoleInput,
  validatePermissionRules,
  validateTemporaryPrivilegeInput
} from "./access-control-ce-fns";

type TAccessControlCeServiceDeps = {
  accessControlCeDAL: TAccessControlCeDALFactory;
  roleService: Pick<TRoleService, "createRole" | "updateRole" | "deleteRole" | "findRoleById">;
  privilegeService: Pick<TPrivilegeService, "createPrivilege" | "changePrivilege" | "deletePrivilege">;
  membershipService: Pick<TMembershipService, "getMember" | "addMembers" | "changeMembership" | "removeMembers">;
  projectPermissionService: Pick<TProjectPermissionService, "getProjectPermission">;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
};

type TMembershipScope = Parameters<TMembershipService["getMember"]>[0];

export type TAccessControlCeServiceFactory = ReturnType<typeof accessControlCeServiceFactory>;

const packPermissionRules = (rules: TCePermissionRule[]) =>
  packRules(rules as Parameters<typeof packRules>[0]);

const unpackPermissionRules = (raw: unknown): TCePermissionRule[] => {
  if (!raw) return [];
  const parsed = typeof raw === "string" ? (JSON.parse(raw) as unknown) : raw;
  return unpackPermissions(parsed) as unknown as TCePermissionRule[];
};

const formatRole = (row: {
  id: string;
  projectId?: string | null;
  name: string;
  slug: string;
  description?: string | null;
  permissions?: unknown;
  createdAt: Date;
  updatedAt: Date;
}) => ({
  id: row.id,
  projectId: row.projectId ?? null,
  name: row.name,
  slug: row.slug,
  description: row.description ?? null,
  permissions: unpackPermissionRules(row.permissions),
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

const formatPrivilege = (row: {
  id: string;
  projectId?: string | null;
  name: string;
  actorUserId?: string | null;
  actorIdentityId?: string | null;
  isTemporary: boolean;
  temporaryMode?: string | null;
  temporaryRange?: string | null;
  temporaryAccessStartTime?: Date | null;
  temporaryAccessEndTime?: Date | null;
  permissions?: unknown;
  createdAt: Date;
  updatedAt: Date;
}) => ({
  id: row.id,
  projectId: row.projectId ?? "",
  name: row.name,
  actorType: (row.actorUserId ? "user" : "identity") as "user" | "identity",
  actorId: row.actorUserId ?? row.actorIdentityId ?? "",
  isTemporary: row.isTemporary,
  temporaryMode: row.temporaryMode ?? null,
  temporaryRange: row.temporaryRange ?? null,
  temporaryAccessStartTime: row.temporaryAccessStartTime ?? null,
  temporaryAccessEndTime: row.temporaryAccessEndTime ?? null,
  permissions: unpackPermissionRules(row.permissions),
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

export const accessControlCeServiceFactory = ({
  accessControlCeDAL,
  roleService,
  membershipService,
  privilegeService,
  projectPermissionService,
  orgPermissionService
}: TAccessControlCeServiceDeps) => {
  const BUILT_IN_ROLES = ["admin", "member", "viewer", "no-access"];
  const FULL_PLAN = { customRoles: true, temporaryAccess: true };

  const toActor = (actorType: "user" | "identity" | "group", actorId: string) => {
    if (actorType === "user") return Actor.user(actorId);
    if (actorType === "identity") return Actor.identity(actorId);
    return Actor.group(actorId);
  };

  const heldRoleInputs = (membership: { roles: Array<{ effectiveSlug: string; isTemporary: boolean; temporaryRange: string | null; temporaryAccessStartTime: Date | null }> }) =>
    membership.roles.map((held) => ({
      role: held.effectiveSlug,
      isTemporary: held.isTemporary,
      temporaryRange: held.temporaryRange,
      temporaryAccessStartTime: held.temporaryAccessStartTime
    }));

  const assignCustomRole = async ({
    scope,
    actorType,
    actorId,
    role,
    temp
  }: {
    scope: TMembershipScope;
    actorType: "user" | "identity" | "group";
    actorId: string;
    role: { id: string; slug: string };
    temp: { isTemporary: boolean; temporaryRange: string | null; temporaryAccessStartTime: Date | null };
  }) => {
    const target = toActor(actorType, actorId);
    const newRole = {
      role: role.slug,
      isTemporary: temp.isTemporary,
      temporaryRange: temp.temporaryRange,
      temporaryAccessStartTime: temp.temporaryAccessStartTime
    };
    const existing = await membershipService.getMember(scope, target);
    if (existing?.roles.some((held) => held.customRoleId === role.id)) {
      throw new BadRequestError({ message: `Role '${role.slug}' is already assigned to this ${actorType}.` });
    }
    if (existing) {
      await membershipService.changeMembership({
        membershipId: existing.id,
        roles: [...heldRoleInputs(existing), newRole],
        builtInRoles: BUILT_IN_ROLES,
        plan: FULL_PLAN
      });
    } else {
      await membershipService.addMembers({
        scope,
        actors: [target],
        roles: [newRole],
        builtInRoles: BUILT_IN_ROLES,
        plan: FULL_PLAN,
        ifAlreadyMember: "refuse",
        ...(scope.scope === AccessScope.Organization ? {} : { parentAccess: { rootOrgId: scope.orgId } })
      });
    }
    const member = await membershipService.getMember(scope, target);
    const created = member?.roles.find((held) => held.customRoleId === role.id);
    if (!member || !created) {
      throw new BadRequestError({ message: `Role '${role.slug}' could not be assigned to this ${actorType}.` });
    }
    return { membershipId: member.id, assignmentId: created.id, createdAt: created.toJSON().createdAt };
  };

  const unassignCustomRole = async ({
    scope,
    actorType,
    actorId,
    role,
    notHeldMessage
  }: {
    scope: TMembershipScope;
    actorType: "user" | "identity" | "group";
    actorId: string;
    role: { id: string };
    notHeldMessage: string;
  }) => {
    const member = await membershipService.getMember(scope, toActor(actorType, actorId));
    const held = member?.roles.filter((assignment) => assignment.customRoleId !== role.id);
    if (!member || !held || held.length === member.roles.length) {
      throw new NotFoundError({ message: notHeldMessage });
    }
    if (!held.length && scope.scope !== AccessScope.Organization) {
      await membershipService.removeMembers({ scope, actors: [toActor(actorType, actorId)] });
      return;
    }
    await membershipService.changeMembership({
      membershipId: member.id,
      roles: heldRoleInputs({ roles: held }),
      builtInRoles: BUILT_IN_ROLES,
      plan: FULL_PLAN
    });
  };

  const assertRulesWithinBounds = (
    permission: { can: (input: { action: never; subject: never; fields?: never }) => boolean },
    rules: TCePermissionRule[]
  ) => {
    for (const rule of rules) {
      if (rule.inverted) continue;
      const actions = Array.isArray(rule.action) ? rule.action : [rule.action];
      const subjects = Array.isArray(rule.subject) ? rule.subject : [rule.subject];
      for (const action of actions) {
        for (const subject of subjects) {
          const allowed = permission.can({
            action: action as never,
            subject: subject as never,
            ...(rule.conditions ? { fields: rule.conditions as never } : {})
          });
          if (!allowed) {
            throw new ForbiddenRequestError({
              message: `Privilege escalation denied: you cannot grant '${action}' on '${subject}' without holding that permission yourself.`
            });
          }
        }
      }
    }
  };

  const assertProjectRolePerm = async (
    actor: TActorContext,
    projectId: string,
    action: ProjectPermissionActions
  ) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    if (!permission.can({ action, subject: ProjectPermissionSub.Role })) {
      throw new ForbiddenRequestError({ message: `You do not have permission to ${action} project roles` });
    }
    return permission;
  };

  const assertOrgRolePerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Role })) {
      throw new ForbiddenRequestError({ message: `You do not have permission to ${action} organization roles` });
    }
    return permission;
  };

  const assertOrgGroupPerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Groups })) {
      throw new ForbiddenRequestError({ message: `You do not have permission to ${action} organization groups` });
    }
  };

  const assertProjectPrivilegePerm = async (
    actor: TActorContext,
    projectId: string,
    actorType: "user" | "identity",
    action: ProjectPermissionActions
  ) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    const subject = actorType === "user" ? ProjectPermissionSub.Member : ProjectPermissionSub.Identity;
    if (!permission.can({ action, subject })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to ${action} additional privileges for ${actorType}s`
      });
    }
    return permission;
  };

  const listProjectRoles = async ({ actor, projectId }: { actor: TActorContext; projectId: string }) => {
    await assertProjectRolePerm(actor, projectId, ProjectPermissionActions.Read);
    const rows = await accessControlCeDAL.listProjectRoles(projectId);
    return rows.map(formatRole);
  };

  const createProjectRole = async ({
    actor,
    projectId,
    name,
    slug,
    description,
    permissions
  }: {
    actor: TActorContext;
    projectId: string;
    name: string;
    slug: string;
    description?: string | null;
    permissions: TCePermissionRule[];
  }) => {
    const permission = await assertProjectRolePerm(actor, projectId, ProjectPermissionActions.Create);
    const validated = validateCustomRoleInput({ name, slug, description, permissions });
    assertRulesWithinBounds(permission, validated.permissions);

    const role = await roleService.createRole({
      owner: { projectId },
      name: validated.name,
      slug: validated.slug,
      description: validated.description,
      rules: validated.permissions
    });

    return formatRole(role.toJSON());
  };

  const updateProjectRole = async ({
    actor,
    projectId,
    roleId,
    name,
    slug,
    description,
    permissions
  }: {
    actor: TActorContext;
    projectId: string;
    roleId: string;
    name?: string;
    slug?: string;
    description?: string | null;
    permissions?: TCePermissionRule[];
  }) => {
    const permission = await assertProjectRolePerm(actor, projectId, ProjectPermissionActions.Edit);
    const existing = (await roleService.findRoleById({ projectId }, roleId))?.toJSON();
    if (!existing) {
      throw new NotFoundError({ message: `Custom role '${roleId}' not found in project '${projectId}'` });
    }

    const nextName = name !== undefined ? name : existing.name;
    const nextSlug = slug !== undefined ? slug : existing.slug;
    const nextPermissions = permissions ?? unpackPermissionRules(existing.permissions);
    const validated = validateCustomRoleInput({
      name: nextName,
      slug: nextSlug,
      description: description !== undefined ? description : existing.description,
      permissions: nextPermissions
    });
    assertRulesWithinBounds(permission, validated.permissions);

    const role = await roleService.updateRole({
      owner: { projectId },
      roleId,
      changes: {
        name: validated.name,
        slug: validated.slug,
        description: validated.description,
        rules: validated.permissions
      }
    });

    return formatRole(role.toJSON());
  };

  const deleteProjectRole = async ({
    actor,
    projectId,
    roleId
  }: {
    actor: TActorContext;
    projectId: string;
    roleId: string;
  }) => {
    await assertProjectRolePerm(actor, projectId, ProjectPermissionActions.Delete);
    const role = await roleService.deleteRole({ owner: { projectId }, roleId });
    return formatRole(role.toJSON());
  };

  const assertProjectAssignmentPerm = async (
    actor: TActorContext,
    projectId: string,
    actorType: "user" | "identity" | "group"
  ) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    let subject = ProjectPermissionSub.Groups;
    if (actorType === "user") {
      subject = ProjectPermissionSub.Member;
    } else if (actorType === "identity") {
      subject = ProjectPermissionSub.Identity;
    }
    if (!permission.can({ action: ProjectPermissionActions.Edit, subject })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to assign roles to ${actorType}s in this project`
      });
    }
    return permission;
  };

  const listProjectRoleAssignments = async ({
    actor,
    projectId,
    roleId
  }: {
    actor: TActorContext;
    projectId: string;
    roleId: string;
  }) => {
    await assertProjectRolePerm(actor, projectId, ProjectPermissionActions.Read);
    const role = (await roleService.findRoleById({ projectId }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Custom role '${roleId}' not found in project '${projectId}'` });
    }
    return accessControlCeDAL.listProjectRoleAssignments(projectId, roleId);
  };

  const assignProjectRole = async ({
    actor,
    projectId,
    roleId,
    actorType,
    actorId,
    isTemporary,
    temporaryRange,
    temporaryAccessStartTime
  }: {
    actor: TActorContext;
    projectId: string;
    roleId: string;
    actorType: "user" | "identity" | "group";
    actorId: string;
    isTemporary: boolean;
    temporaryRange?: string | null;
    temporaryAccessStartTime?: Date | null;
  }) => {
    const permission = await assertProjectAssignmentPerm(actor, projectId, actorType);
    const role = (await roleService.findRoleById({ projectId }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Custom role '${roleId}' not found in project '${projectId}'` });
    }

    const roleRules = unpackPermissionRules(role.permissions);
    assertRulesWithinBounds(permission, roleRules);

    if (actorType === "group") {
      const group = await accessControlCeDAL.findGroupById(actor.org.id, actorId);
      if (!group) {
        throw new NotFoundError({ message: `Group '${actorId}' not found in this organization.` });
      }
    } else {
      const inOrg = await accessControlCeDAL.isMemberInOrg(actor.org.id, actorType, actorId);
      if (!inOrg) {
        throw new NotFoundError({
          message: `${actorType === "user" ? "User" : "Identity"} '${actorId}' is not a member of this organization.`
        });
      }
    }

    const temp = validateTemporaryPrivilegeInput({
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime
    });

    const assigned = await assignCustomRole({
      scope: { scope: AccessScope.Project, orgId: actor.org.id, projectId },
      actorType,
      actorId,
      role,
      temp
    });

    return {
      id: assigned.assignmentId,
      membershipId: assigned.membershipId,
      roleSlug: role.slug,
      actorType,
      actorId,
      isTemporary: temp.isTemporary,
      temporaryRange: temp.temporaryRange,
      temporaryAccessStartTime: temp.temporaryAccessStartTime,
      temporaryAccessEndTime: temp.temporaryAccessEndTime,
      createdAt: assigned.createdAt
    };
  };

  const unassignProjectRole = async ({
    actor,
    projectId,
    roleId,
    actorType,
    actorId
  }: {
    actor: TActorContext;
    projectId: string;
    roleId: string;
    actorType: "user" | "identity" | "group";
    actorId: string;
  }) => {
    await assertProjectAssignmentPerm(actor, projectId, actorType);
    const role = (await roleService.findRoleById({ projectId }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Custom role '${roleId}' not found in project '${projectId}'` });
    }
    await unassignCustomRole({
      scope: { scope: AccessScope.Project, orgId: actor.org.id, projectId },
      actorType,
      actorId,
      role,
      notHeldMessage: `${actorType} '${actorId}' does not hold role '${role.slug}' in this project.`
    });
    return { removed: true, roleSlug: role.slug };
  };

  const listOrgRoles = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgRolePerm(actor, OrgPermissionActions.Read);
    const rows = await accessControlCeDAL.listOrgRoles(actor.org.id);
    return rows.map(formatRole);
  };

  const createOrgRole = async ({
    actor,
    name,
    slug,
    description,
    permissions
  }: {
    actor: TActorContext;
    name: string;
    slug: string;
    description?: string | null;
    permissions: TCePermissionRule[];
  }) => {
    const permission = await assertOrgRolePerm(actor, OrgPermissionActions.Create);
    const validated = validateCustomRoleInput({ name, slug, description, permissions });
    assertRulesWithinBounds(permission, validated.permissions);

    const role = await roleService.createRole({
      owner: { orgId: actor.org.id },
      name: validated.name,
      slug: validated.slug,
      description: validated.description,
      rules: validated.permissions
    });

    return formatRole(role.toJSON());
  };

  const updateOrgRole = async ({
    actor,
    roleId,
    name,
    slug,
    description,
    permissions
  }: {
    actor: TActorContext;
    roleId: string;
    name?: string;
    slug?: string;
    description?: string | null;
    permissions?: TCePermissionRule[];
  }) => {
    const permission = await assertOrgRolePerm(actor, OrgPermissionActions.Edit);
    const existing = (await roleService.findRoleById({ orgId: actor.org.id }, roleId))?.toJSON();
    if (!existing) {
      throw new NotFoundError({ message: `Organization role '${roleId}' not found` });
    }

    const validated = validateCustomRoleInput({
      name: name !== undefined ? name : existing.name,
      slug: slug !== undefined ? slug : existing.slug,
      description: description !== undefined ? description : existing.description,
      permissions: permissions ?? unpackPermissionRules(existing.permissions)
    });
    assertRulesWithinBounds(permission, validated.permissions);

    const role = await roleService.updateRole({
      owner: { orgId: actor.org.id },
      roleId,
      changes: {
        name: validated.name,
        slug: validated.slug,
        description: validated.description,
        rules: validated.permissions
      }
    });

    return formatRole(role.toJSON());
  };

  const deleteOrgRole = async ({ actor, roleId }: { actor: TActorContext; roleId: string }) => {
    await assertOrgRolePerm(actor, OrgPermissionActions.Delete);
    const role = await roleService.deleteRole({ owner: { orgId: actor.org.id }, roleId });
    return formatRole(role.toJSON());
  };

  const assertOrgAssignmentPerm = async (
    actor: TActorContext,
    actorType: "user" | "identity" | "group"
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    let subject = OrgPermissionSubjects.Groups;
    if (actorType === "user") {
      subject = OrgPermissionSubjects.Member;
    } else if (actorType === "identity") {
      subject = OrgPermissionSubjects.Identity;
    }
    if (!permission.can({ action: OrgPermissionActions.Edit, subject })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to assign organization roles to ${actorType}s`
      });
    }
    return permission;
  };

  const listOrgRoleAssignments = async ({ actor, roleId }: { actor: TActorContext; roleId: string }) => {
    await assertOrgRolePerm(actor, OrgPermissionActions.Read);
    const role = (await roleService.findRoleById({ orgId: actor.org.id }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Organization role '${roleId}' not found` });
    }
    return accessControlCeDAL.listOrgRoleAssignments(actor.org.id, roleId);
  };

  const assignOrgRole = async ({
    actor,
    roleId,
    actorType,
    actorId,
    isTemporary,
    temporaryRange,
    temporaryAccessStartTime
  }: {
    actor: TActorContext;
    roleId: string;
    actorType: "user" | "identity" | "group";
    actorId: string;
    isTemporary: boolean;
    temporaryRange?: string | null;
    temporaryAccessStartTime?: Date | null;
  }) => {
    const permission = await assertOrgAssignmentPerm(actor, actorType);
    const role = (await roleService.findRoleById({ orgId: actor.org.id }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Organization role '${roleId}' not found` });
    }

    const roleRules = unpackPermissionRules(role.permissions);
    assertRulesWithinBounds(permission, roleRules);

    if (actorType === "group") {
      const group = await accessControlCeDAL.findGroupById(actor.org.id, actorId);
      if (!group) {
        throw new NotFoundError({ message: `Group '${actorId}' not found in this organization.` });
      }
    } else {
      const inOrg = await accessControlCeDAL.isMemberInOrg(actor.org.id, actorType, actorId);
      if (!inOrg) {
        throw new NotFoundError({
          message: `${actorType === "user" ? "User" : "Identity"} '${actorId}' is not a member of this organization.`
        });
      }
    }

    const temp = validateTemporaryPrivilegeInput({
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime
    });

    const assigned = await assignCustomRole({
      scope: { scope: AccessScope.Organization, orgId: actor.org.id },
      actorType,
      actorId,
      role,
      temp
    });

    return {
      id: assigned.assignmentId,
      membershipId: assigned.membershipId,
      roleSlug: role.slug,
      actorType,
      actorId,
      isTemporary: temp.isTemporary,
      temporaryRange: temp.temporaryRange,
      temporaryAccessStartTime: temp.temporaryAccessStartTime,
      temporaryAccessEndTime: temp.temporaryAccessEndTime,
      createdAt: assigned.createdAt
    };
  };

  const unassignOrgRole = async ({
    actor,
    roleId,
    actorType,
    actorId
  }: {
    actor: TActorContext;
    roleId: string;
    actorType: "user" | "identity" | "group";
    actorId: string;
  }) => {
    await assertOrgAssignmentPerm(actor, actorType);
    const role = (await roleService.findRoleById({ orgId: actor.org.id }, roleId))?.toJSON();
    if (!role) {
      throw new NotFoundError({ message: `Organization role '${roleId}' not found` });
    }
    await unassignCustomRole({
      scope: { scope: AccessScope.Organization, orgId: actor.org.id },
      actorType,
      actorId,
      role,
      notHeldMessage: `${actorType} '${actorId}' does not hold organization role '${role.slug}'.`
    });
    return { removed: true, roleSlug: role.slug };
  };

  const listGroups = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Read);
    return accessControlCeDAL.listGroupsByOrg(actor.org.id);
  };

  const createGroup = async ({
    actor,
    name,
    slug
  }: {
    actor: TActorContext;
    name: string;
    slug: string;
  }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Create);
    const trimmedName = name.trim();
    if (!trimmedName || trimmedName.length > 64) {
      throw new BadRequestError({ message: "Group name must be between 1 and 64 characters." });
    }
    const normalizedSlug = normalizeGroupSlug(slug);

    const existing = await accessControlCeDAL.findGroupBySlug(actor.org.id, normalizedSlug);
    if (existing) {
      throw new BadRequestError({
        message: `A group with slug '${normalizedSlug}' already exists in this organization.`
      });
    }

    const existingName = await accessControlCeDAL.findGroupByName(actor.org.id, trimmedName);
    if (existingName) {
      throw new BadRequestError({
        message: `A group named '${trimmedName}' already exists in this organization.`
      });
    }

    return accessControlCeDAL.createGroup({
      orgId: actor.org.id,
      name: trimmedName,
      slug: normalizedSlug
    });
  };

  const updateGroup = async ({
    actor,
    groupId,
    name,
    slug
  }: {
    actor: TActorContext;
    groupId: string;
    name?: string;
    slug?: string;
  }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Edit);
    const existing = await accessControlCeDAL.findGroupById(actor.org.id, groupId);
    if (!existing) {
      throw new NotFoundError({ message: `Group '${groupId}' not found` });
    }

    const updates: Partial<{ name: string; slug: string }> = {};
    if (name !== undefined) {
      const trimmedName = name.trim();
      if (!trimmedName || trimmedName.length > 64) {
        throw new BadRequestError({ message: "Group name must be between 1 and 64 characters." });
      }
      if (trimmedName !== existing.name) {
        const nameConflict = await accessControlCeDAL.findGroupByName(actor.org.id, trimmedName);
        if (nameConflict && nameConflict.id !== groupId) {
          throw new BadRequestError({
            message: `A group named '${trimmedName}' already exists in this organization.`
          });
        }
      }
      updates.name = trimmedName;
    }
    if (slug !== undefined) {
      const normalizedSlug = normalizeGroupSlug(slug);
      if (normalizedSlug !== existing.slug) {
        const conflict = await accessControlCeDAL.findGroupBySlug(actor.org.id, normalizedSlug);
        if (conflict && conflict.id !== groupId) {
          throw new BadRequestError({
            message: `A group with slug '${normalizedSlug}' already exists in this organization.`
          });
        }
      }
      updates.slug = normalizedSlug;
    }

    return accessControlCeDAL.updateGroup(groupId, updates);
  };

  const deleteGroup = async ({ actor, groupId }: { actor: TActorContext; groupId: string }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Delete);
    const existing = await accessControlCeDAL.findGroupById(actor.org.id, groupId);
    if (!existing) {
      throw new NotFoundError({ message: `Group '${groupId}' not found` });
    }
    await accessControlCeDAL.deleteGroup(groupId);
    return existing;
  };

  const listGroupMembers = async ({ actor, groupId }: { actor: TActorContext; groupId: string }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Read);
    const existing = await accessControlCeDAL.findGroupById(actor.org.id, groupId);
    if (!existing) {
      throw new NotFoundError({ message: `Group '${groupId}' not found` });
    }
    return accessControlCeDAL.listGroupMembers(groupId);
  };

  const addGroupMember = async ({
    actor,
    groupId,
    memberType,
    memberId
  }: {
    actor: TActorContext;
    groupId: string;
    memberType: "user" | "identity";
    memberId: string;
  }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Edit);
    const existing = await accessControlCeDAL.findGroupById(actor.org.id, groupId);
    if (!existing) {
      throw new NotFoundError({ message: `Group '${groupId}' not found` });
    }

    const inOrg = await accessControlCeDAL.isMemberInOrg(actor.org.id, memberType, memberId);
    if (!inOrg) {
      throw new NotFoundError({
        message: `${memberType === "user" ? "User" : "Identity"} '${memberId}' is not a member of this organization.`
      });
    }

    const alreadyMember = await accessControlCeDAL.isMemberInGroup(groupId, memberType, memberId);
    if (alreadyMember) {
      throw new BadRequestError({
        message: `${memberType === "user" ? "User" : "Identity"} '${memberId}' is already in group '${existing.slug}'.`
      });
    }

    const added = await accessControlCeDAL.addGroupMember(groupId, memberType, memberId);
    return { id: added.id, groupName: existing.name, groupSlug: existing.slug };
  };

  const removeGroupMember = async ({
    actor,
    groupId,
    memberType,
    memberId
  }: {
    actor: TActorContext;
    groupId: string;
    memberType: "user" | "identity";
    memberId: string;
  }) => {
    await assertOrgGroupPerm(actor, OrgPermissionActions.Edit);
    const existing = await accessControlCeDAL.findGroupById(actor.org.id, groupId);
    if (!existing) {
      throw new NotFoundError({ message: `Group '${groupId}' not found` });
    }
    const removed = await accessControlCeDAL.removeGroupMember(groupId, memberType, memberId);
    if (!removed) {
      throw new NotFoundError({
        message: `${memberType === "user" ? "User" : "Identity"} '${memberId}' is not in group '${existing.slug}'.`
      });
    }
    return { removed: true, groupName: existing.name, groupSlug: existing.slug };
  };

  const listProjectPrivileges = async ({
    actor,
    projectId,
    actorType,
    actorId
  }: {
    actor: TActorContext;
    projectId: string;
    actorType?: "user" | "identity";
    actorId?: string;
  }) => {
    if (actorType) {
      await assertProjectPrivilegePerm(actor, projectId, actorType, ProjectPermissionActions.Read);
      const rows = await accessControlCeDAL.listProjectPrivileges(projectId, { actorType, actorId });
      return rows.map(formatPrivilege);
    }

    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    const canReadUsers = permission.can({
      action: ProjectPermissionActions.Read,
      subject: ProjectPermissionSub.Member
    });
    const canReadIdentities = permission.can({
      action: ProjectPermissionActions.Read,
      subject: ProjectPermissionSub.Identity
    });

    if (!canReadUsers && !canReadIdentities) {
      throw new ForbiddenRequestError({
        message: "You do not have permission to read additional privileges in this project"
      });
    }

    let scopedActorType: "user" | "identity" | undefined;
    if (canReadUsers && !canReadIdentities) {
      scopedActorType = "user";
    } else if (!canReadUsers && canReadIdentities) {
      scopedActorType = "identity";
    }

    const rows = await accessControlCeDAL.listProjectPrivileges(projectId, {
      actorType: scopedActorType,
      actorId
    });
    return rows.map(formatPrivilege);
  };

  const createProjectPrivilege = async ({
    actor,
    projectId,
    actorType,
    actorId,
    name,
    isTemporary,
    temporaryRange,
    temporaryAccessStartTime,
    permissions
  }: {
    actor: TActorContext;
    projectId: string;
    actorType: "user" | "identity";
    actorId: string;
    name: string;
    isTemporary: boolean;
    temporaryRange?: string | null;
    temporaryAccessStartTime?: Date | null;
    permissions: TCePermissionRule[];
  }) => {
    const permission = await assertProjectPrivilegePerm(actor, projectId, actorType, ProjectPermissionActions.Edit);
    const trimmedName = name.trim();
    if (!trimmedName || trimmedName.length > 64) {
      throw new BadRequestError({ message: "Privilege name must be between 1 and 64 characters." });
    }
    validatePermissionRules(permissions);
    assertRulesWithinBounds(permission, permissions);

    const inOrg = await accessControlCeDAL.isMemberInOrg(actor.org.id, actorType, actorId);
    if (!inOrg) {
      throw new NotFoundError({
        message: `${actorType === "user" ? "User" : "Identity"} '${actorId}' is not a member of this organization.`
      });
    }

    const temp = validateTemporaryPrivilegeInput({
      isTemporary,
      temporaryRange,
      temporaryAccessStartTime
    });

    const privilege = await privilegeService.createPrivilege({
      projectId,
      actor: toActor(actorType, actorId) as Actor<ActorType.USER | ActorType.IDENTITY>,
      name: trimmedName,
      rules: permissions,
      isTemporary: temp.isTemporary,
      temporaryRange: temp.temporaryRange,
      temporaryAccessStartTime: temp.temporaryAccessStartTime
    });
    const row = privilege.toJSON();

    return formatPrivilege(row);
  };

  const updateProjectPrivilege = async ({
    actor,
    projectId,
    privilegeId,
    name,
    isTemporary,
    temporaryRange,
    temporaryAccessStartTime,
    permissions
  }: {
    actor: TActorContext;
    projectId: string;
    privilegeId: string;
    name?: string;
    isTemporary?: boolean;
    temporaryRange?: string | null;
    temporaryAccessStartTime?: Date | null;
    permissions?: TCePermissionRule[];
  }) => {
    const existing = await accessControlCeDAL.findProjectPrivilegeById(projectId, privilegeId);
    if (!existing) {
      throw new NotFoundError({ message: `Additional privilege '${privilegeId}' not found` });
    }
    const actorType = existing.actorUserId ? "user" : "identity";
    const permission = await assertProjectPrivilegePerm(actor, projectId, actorType, ProjectPermissionActions.Edit);

    const updates: Parameters<TAccessControlCeDALFactory["updateProjectPrivilege"]>[1] = {};
    if (name !== undefined) {
      const trimmedName = name.trim();
      if (!trimmedName || trimmedName.length > 64) {
        throw new BadRequestError({ message: "Privilege name must be between 1 and 64 characters." });
      }
      const actorId = existing.actorUserId ?? existing.actorIdentityId ?? "";
      if (trimmedName !== existing.name) {
        const conflict = await accessControlCeDAL.findProjectPrivilegeByName(
          projectId,
          actorType,
          actorId,
          trimmedName
        );
        if (conflict && conflict.id !== privilegeId) {
          throw new BadRequestError({
            message: `An additional privilege named '${trimmedName}' already exists for this ${actorType}.`
          });
        }
      }
      updates.name = trimmedName;
    }
    if (permissions !== undefined) {
      validatePermissionRules(permissions);
      assertRulesWithinBounds(permission, permissions);
      updates.permissions = packPermissionRules(permissions);
    }
    if (isTemporary !== undefined || temporaryRange !== undefined || temporaryAccessStartTime !== undefined) {
      const temp = validateTemporaryPrivilegeInput({
        isTemporary: isTemporary ?? existing.isTemporary,
        temporaryRange: temporaryRange !== undefined ? temporaryRange : existing.temporaryRange,
        temporaryAccessStartTime:
          temporaryAccessStartTime !== undefined ? temporaryAccessStartTime : existing.temporaryAccessStartTime
      });
      updates.isTemporary = temp.isTemporary;
      updates.temporaryMode = temp.temporaryMode;
      updates.temporaryRange = temp.temporaryRange;
      updates.temporaryAccessStartTime = temp.temporaryAccessStartTime;
      updates.temporaryAccessEndTime = temp.temporaryAccessEndTime;
    }

    const holder = toActor(actorType, existing.actorUserId ?? existing.actorIdentityId ?? "") as Actor<
      ActorType.USER | ActorType.IDENTITY
    >;
    const privilege = await privilegeService.changePrivilege({
      projectId,
      actor: holder,
      privilegeId,
      changes: {
        name: updates.name,
        rules: permissions,
        isTemporary: updates.isTemporary,
        temporaryRange: updates.temporaryRange,
        temporaryAccessStartTime: updates.temporaryAccessStartTime
      }
    });
    const row = privilege.toJSON();
    return formatPrivilege(row);
  };

  const deleteProjectPrivilege = async ({
    actor,
    projectId,
    privilegeId
  }: {
    actor: TActorContext;
    projectId: string;
    privilegeId: string;
  }) => {
    const existing = await accessControlCeDAL.findProjectPrivilegeById(projectId, privilegeId);
    if (!existing) {
      throw new NotFoundError({ message: `Additional privilege '${privilegeId}' not found` });
    }
    const actorType = existing.actorUserId ? "user" : "identity";
    await assertProjectPrivilegePerm(actor, projectId, actorType, ProjectPermissionActions.Edit);

    await privilegeService.deletePrivilege({
      projectId,
      actor: toActor(actorType, existing.actorUserId ?? existing.actorIdentityId ?? "") as Actor<
        ActorType.USER | ActorType.IDENTITY
      >,
      privilegeId
    });
    return formatPrivilege(existing);
  };

  const evaluateProjectPermission = async ({
    actor,
    projectId,
    action,
    subject,
    fields
  }: {
    actor: TActorContext;
    projectId: string;
    action: string;
    subject: string;
    fields?: Record<string, unknown>;
  }) => {
    const permission = await projectPermissionService.getProjectPermission({ actor, projectId });
    const allowed = permission.can({
      action: action as never,
      subject: subject as never,
      ...(fields ? { fields: fields as never } : {})
    });

    return {
      allowed,
      action,
      subject,
      fields: fields ?? {},
      reason: allowed
        ? `Actor is allowed to perform '${action}' on '${subject}'.`
        : `Actor is denied '${action}' on '${subject}'.`
    };
  };

  return {
    listProjectRoles,
    createProjectRole,
    updateProjectRole,
    deleteProjectRole,
    listProjectRoleAssignments,
    assignProjectRole,
    unassignProjectRole,
    listOrgRoles,
    createOrgRole,
    updateOrgRole,
    deleteOrgRole,
    listOrgRoleAssignments,
    assignOrgRole,
    unassignOrgRole,
    listGroups,
    createGroup,
    updateGroup,
    deleteGroup,
    listGroupMembers,
    addGroupMember,
    removeGroupMember,
    listProjectPrivileges,
    createProjectPrivilege,
    updateProjectPrivilege,
    deleteProjectPrivilege,
    evaluateProjectPermission
  };
};
