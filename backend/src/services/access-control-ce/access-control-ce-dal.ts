import { Knex } from "knex";

import { TDbClient } from "@app/db";
import {
  TableName,
  TAdditionalPrivileges,
  TGroups,
  TRoles
} from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";

export type TGroupMemberSummary = {
  id: string;
  memberId: string;
  memberType: "user" | "identity";
  name: string;
  email?: string | null;
  createdAt: Date;
};

export type TRoleAssignmentSummary = {
  id: string;
  membershipId: string;
  actorType: "user" | "identity" | "group";
  actorId: string;
  isTemporary: boolean;
  temporaryRange: string | null;
  temporaryAccessStartTime: Date | null;
  temporaryAccessEndTime: Date | null;
  createdAt: Date;
};

export type TAccessControlCeDALFactory = ReturnType<typeof accessControlCeDALFactory>;

export const accessControlCeDALFactory = (db: TDbClient) => {
  const listProjectRoles = async (projectId: string, tx?: Knex): Promise<TRoles[]> => {
    try {
      return await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ projectId })
        .orderBy("createdAt", "desc")
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListProjectRoles" });
    }
  };

  const findProjectRoleById = async (projectId: string, roleId: string, tx?: Knex): Promise<TRoles | null> => {
    try {
      const row = await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ id: roleId, projectId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindProjectRoleById" });
    }
  };

  const findProjectRoleBySlug = async (projectId: string, slug: string, tx?: Knex): Promise<TRoles | null> => {
    try {
      const row = await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ projectId, slug })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindProjectRoleBySlug" });
    }
  };

  const countRoleAssignments = async (roleId: string, tx?: Knex): Promise<number> => {
    try {
      const result = await (tx || db.replicaNode())(TableName.MembershipRole)
        .where({ customRoleId: roleId })
        .count<{ count: string }[]>("* as count")
        .first();
      return Number(result?.count ?? 0);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCountRoleAssignments" });
    }
  };

  const listProjectRoleAssignments = async (
    projectId: string,
    roleId: string,
    tx?: Knex
  ): Promise<TRoleAssignmentSummary[]> => {
    try {
      const rows = await (tx || db.replicaNode())(TableName.MembershipRole)
        .join(TableName.Membership, `${TableName.MembershipRole}.membershipId`, `${TableName.Membership}.id`)
        .where(`${TableName.Membership}.scopeProjectId`, projectId)
        .where(`${TableName.Membership}.scope`, "project")
        .where(`${TableName.MembershipRole}.customRoleId`, roleId)
        .select<
          {
            id: string;
            membershipId: string;
            actorUserId: string | null;
            actorIdentityId: string | null;
            actorGroupId: string | null;
            isTemporary: boolean;
            temporaryRange: string | null;
            temporaryAccessStartTime: Date | null;
            temporaryAccessEndTime: Date | null;
            createdAt: Date;
          }[]
        >(
          `${TableName.MembershipRole}.id`,
          `${TableName.MembershipRole}.membershipId`,
          `${TableName.Membership}.actorUserId`,
          `${TableName.Membership}.actorIdentityId`,
          `${TableName.Membership}.actorGroupId`,
          `${TableName.MembershipRole}.isTemporary`,
          `${TableName.MembershipRole}.temporaryRange`,
          `${TableName.MembershipRole}.temporaryAccessStartTime`,
          `${TableName.MembershipRole}.temporaryAccessEndTime`,
          `${TableName.MembershipRole}.createdAt`
        );

      return rows.map((row) => {
        let actorType: "user" | "identity" | "group" = "group";
        let actorId = row.actorGroupId ?? "";
        if (row.actorUserId) {
          actorType = "user";
          actorId = row.actorUserId;
        } else if (row.actorIdentityId) {
          actorType = "identity";
          actorId = row.actorIdentityId;
        }
        return {
          id: row.id,
          membershipId: row.membershipId,
          actorType,
          actorId,
          isTemporary: row.isTemporary,
          temporaryRange: row.temporaryRange,
          temporaryAccessStartTime: row.temporaryAccessStartTime,
          temporaryAccessEndTime: row.temporaryAccessEndTime,
          createdAt: row.createdAt
        };
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListProjectRoleAssignments" });
    }
  };

  const findProjectMembership = async (
    projectId: string,
    actorType: "user" | "identity" | "group",
    actorId: string,
    tx?: Knex
  ): Promise<{ id: string } | null> => {
    try {
      let actorColumn: Record<string, string> = { actorGroupId: actorId };
      if (actorType === "user") {
        actorColumn = { actorUserId: actorId };
      } else if (actorType === "identity") {
        actorColumn = { actorIdentityId: actorId };
      }
      const row = await (tx || db.replicaNode())(TableName.Membership)
        .where({ scope: "project", scopeProjectId: projectId, ...actorColumn })
        .first<{ id: string }>("id");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindProjectMembership" });
    }
  };

  const createProjectMembership = async (
    data: {
      orgId: string;
      projectId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
    },
    tx?: Knex
  ): Promise<{ id: string }> => {
    try {
      const [row] = await (tx || db)(TableName.Membership)
        .insert({
          scope: "project",
          scopeOrgId: data.orgId,
          scopeProjectId: data.projectId,
          actorUserId: data.actorType === "user" ? data.actorId : null,
          actorIdentityId: data.actorType === "identity" ? data.actorId : null,
          actorGroupId: data.actorType === "group" ? data.actorId : null
        })
        .returning<{ id: string }[]>(["id"]);
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateProjectMembership" });
    }
  };

  const findMembershipCustomRole = async (
    membershipId: string,
    roleId: string,
    tx?: Knex
  ): Promise<{ id: string } | null> => {
    try {
      const row = await (tx || db.replicaNode())(TableName.MembershipRole)
        .where({ membershipId, customRoleId: roleId })
        .first<{ id: string }>("id");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindMembershipCustomRole" });
    }
  };

  const assignCustomRoleToMembership = async (
    data: {
      membershipId: string;
      roleId: string;
      isTemporary: boolean;
      temporaryMode: string | null;
      temporaryRange: string | null;
      temporaryAccessStartTime: Date | null;
      temporaryAccessEndTime: Date | null;
    },
    tx?: Knex
  ): Promise<{ id: string; createdAt: Date }> => {
    try {
      const [row] = await (tx || db)(TableName.MembershipRole)
        .insert({
          membershipId: data.membershipId,
          role: "custom",
          customRoleId: data.roleId,
          isTemporary: data.isTemporary,
          temporaryMode: data.temporaryMode,
          temporaryRange: data.temporaryRange,
          temporaryAccessStartTime: data.temporaryAccessStartTime,
          temporaryAccessEndTime: data.temporaryAccessEndTime
        })
        .returning<{ id: string; createdAt: Date }[]>(["id", "createdAt"]);
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAssignCustomRoleToMembership" });
    }
  };

  const listOrgRoleAssignments = async (
    orgId: string,
    roleId: string,
    tx?: Knex
  ): Promise<TRoleAssignmentSummary[]> => {
    try {
      const rows = await (tx || db.replicaNode())(TableName.MembershipRole)
        .join(TableName.Membership, `${TableName.MembershipRole}.membershipId`, `${TableName.Membership}.id`)
        .where(`${TableName.Membership}.scopeOrgId`, orgId)
        .where(`${TableName.Membership}.scope`, "organization")
        .where(`${TableName.MembershipRole}.customRoleId`, roleId)
        .select<
          {
            id: string;
            membershipId: string;
            actorUserId: string | null;
            actorIdentityId: string | null;
            actorGroupId: string | null;
            isTemporary: boolean;
            temporaryRange: string | null;
            temporaryAccessStartTime: Date | null;
            temporaryAccessEndTime: Date | null;
            createdAt: Date;
          }[]
        >(
          `${TableName.MembershipRole}.id`,
          `${TableName.MembershipRole}.membershipId`,
          `${TableName.Membership}.actorUserId`,
          `${TableName.Membership}.actorIdentityId`,
          `${TableName.Membership}.actorGroupId`,
          `${TableName.MembershipRole}.isTemporary`,
          `${TableName.MembershipRole}.temporaryRange`,
          `${TableName.MembershipRole}.temporaryAccessStartTime`,
          `${TableName.MembershipRole}.temporaryAccessEndTime`,
          `${TableName.MembershipRole}.createdAt`
        );

      return rows.map((row) => {
        let actorType: "user" | "identity" | "group" = "group";
        let actorId = row.actorGroupId ?? "";
        if (row.actorUserId) {
          actorType = "user";
          actorId = row.actorUserId;
        } else if (row.actorIdentityId) {
          actorType = "identity";
          actorId = row.actorIdentityId;
        }
        return {
          id: row.id,
          membershipId: row.membershipId,
          actorType,
          actorId,
          isTemporary: row.isTemporary,
          temporaryRange: row.temporaryRange,
          temporaryAccessStartTime: row.temporaryAccessStartTime,
          temporaryAccessEndTime: row.temporaryAccessEndTime,
          createdAt: row.createdAt
        };
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListOrgRoleAssignments" });
    }
  };

  const findOrgMembership = async (
    orgId: string,
    actorType: "user" | "identity" | "group",
    actorId: string,
    tx?: Knex
  ): Promise<{ id: string } | null> => {
    try {
      let actorColumn: Record<string, string> = { actorGroupId: actorId };
      if (actorType === "user") {
        actorColumn = { actorUserId: actorId };
      } else if (actorType === "identity") {
        actorColumn = { actorIdentityId: actorId };
      }
      const row = await (tx || db.replicaNode())(TableName.Membership)
        .where({ scope: "organization", scopeOrgId: orgId, ...actorColumn })
        .first<{ id: string }>("id");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindOrgMembership" });
    }
  };

  const createOrgMembership = async (
    data: {
      orgId: string;
      actorType: "user" | "identity" | "group";
      actorId: string;
    },
    tx?: Knex
  ): Promise<{ id: string }> => {
    try {
      const [row] = await (tx || db)(TableName.Membership)
        .insert({
          scope: "organization",
          scopeOrgId: data.orgId,
          actorUserId: data.actorType === "user" ? data.actorId : null,
          actorIdentityId: data.actorType === "identity" ? data.actorId : null,
          actorGroupId: data.actorType === "group" ? data.actorId : null
        })
        .returning<{ id: string }[]>(["id"]);
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateOrgMembership" });
    }
  };

  const unassignCustomRoleFromMembership = async (
    membershipId: string,
    roleId: string,
    tx?: Knex
  ): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(TableName.MembershipRole)
        .where({ membershipId, customRoleId: roleId })
        .del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeUnassignCustomRoleFromMembership" });
    }
  };

  const createProjectRole = async (
    data: {
      projectId: string;
      name: string;
      slug: string;
      description: string | null;
      permissions: unknown;
    },
    tx?: Knex
  ): Promise<TRoles> => {
    try {
      const [row] = await (tx || db)<TRoles>(TableName.Role)
        .insert({
          projectId: data.projectId,
          name: data.name,
          slug: data.slug,
          description: data.description,
          permissions: JSON.stringify(data.permissions) as unknown
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateProjectRole" });
    }
  };

  const updateProjectRole = async (
    roleId: string,
    data: Partial<{
      name: string;
      slug: string;
      description: string | null;
      permissions: unknown;
    }>,
    tx?: Knex
  ): Promise<TRoles> => {
    try {
      const payload: Record<string, unknown> = { updatedAt: new Date() };
      if (data.name !== undefined) payload.name = data.name;
      if (data.slug !== undefined) payload.slug = data.slug;
      if (data.description !== undefined) payload.description = data.description;
      if (data.permissions !== undefined) payload.permissions = JSON.stringify(data.permissions);

      const [row] = await (tx || db)<TRoles>(TableName.Role)
        .where({ id: roleId })
        .update(payload)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeUpdateProjectRole" });
    }
  };

  const deleteProjectRole = async (roleId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(TableName.Role).where({ id: roleId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeDeleteProjectRole" });
    }
  };

  const listOrgRoles = async (orgId: string, tx?: Knex): Promise<TRoles[]> => {
    try {
      return await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ orgId })
        .whereNull("projectId")
        .orderBy("createdAt", "desc")
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListOrgRoles" });
    }
  };

  const findOrgRoleById = async (orgId: string, roleId: string, tx?: Knex): Promise<TRoles | null> => {
    try {
      const row = await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ id: roleId, orgId })
        .whereNull("projectId")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindOrgRoleById" });
    }
  };

  const findOrgRoleBySlug = async (orgId: string, slug: string, tx?: Knex): Promise<TRoles | null> => {
    try {
      const row = await (tx || db.replicaNode())<TRoles>(TableName.Role)
        .where({ orgId, slug })
        .whereNull("projectId")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindOrgRoleBySlug" });
    }
  };

  const createOrgRole = async (
    data: {
      orgId: string;
      name: string;
      slug: string;
      description: string | null;
      permissions: unknown;
    },
    tx?: Knex
  ): Promise<TRoles> => {
    try {
      const [row] = await (tx || db)<TRoles>(TableName.Role)
        .insert({
          orgId: data.orgId,
          projectId: null,
          name: data.name,
          slug: data.slug,
          description: data.description,
          permissions: JSON.stringify(data.permissions) as unknown
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateOrgRole" });
    }
  };

  const updateOrgRole = async (
    roleId: string,
    data: Partial<{
      name: string;
      slug: string;
      description: string | null;
      permissions: unknown;
    }>,
    tx?: Knex
  ): Promise<TRoles> => updateProjectRole(roleId, data, tx);

  const deleteOrgRole = async (roleId: string, tx?: Knex): Promise<boolean> => deleteProjectRole(roleId, tx);

  const listGroupsByOrg = async (orgId: string, tx?: Knex): Promise<TGroups[]> => {
    try {
      return await (tx || db.replicaNode())<TGroups>(TableName.Groups)
        .where({ orgId })
        .orderBy("createdAt", "desc")
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListGroupsByOrg" });
    }
  };

  const findGroupById = async (orgId: string, groupId: string, tx?: Knex): Promise<TGroups | null> => {
    try {
      const row = await (tx || db.replicaNode())<TGroups>(TableName.Groups)
        .where({ id: groupId, orgId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindGroupById" });
    }
  };

  const findGroupBySlug = async (orgId: string, slug: string, tx?: Knex): Promise<TGroups | null> => {
    try {
      const row = await (tx || db.replicaNode())<TGroups>(TableName.Groups)
        .where({ orgId, slug })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindGroupBySlug" });
    }
  };

  const findGroupByName = async (orgId: string, name: string, tx?: Knex): Promise<TGroups | null> => {
    try {
      const row = await (tx || db.replicaNode())<TGroups>(TableName.Groups)
        .where({ orgId, name })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindGroupByName" });
    }
  };

  const createGroup = async (
    data: { orgId: string; name: string; slug: string },
    tx?: Knex
  ): Promise<TGroups> => {
    try {
      const [row] = await (tx || db)<TGroups>(TableName.Groups)
        .insert({
          orgId: data.orgId,
          name: data.name,
          slug: data.slug
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateGroup" });
    }
  };

  const updateGroup = async (
    groupId: string,
    data: Partial<{ name: string; slug: string }>,
    tx?: Knex
  ): Promise<TGroups> => {
    try {
      const [row] = await (tx || db)<TGroups>(TableName.Groups)
        .where({ id: groupId })
        .update({ ...data, updatedAt: new Date() })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeUpdateGroup" });
    }
  };

  const deleteGroup = async (groupId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(TableName.Groups).where({ id: groupId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeDeleteGroup" });
    }
  };

  const listGroupMembers = async (
    groupId: string,
    tx?: Knex
  ): Promise<{ users: TGroupMemberSummary[]; identities: TGroupMemberSummary[] }> => {
    try {
      const conn = tx || db.replicaNode();
      const userRows = await conn(TableName.UserGroupMembership)
        .join(TableName.Users, `${TableName.UserGroupMembership}.userId`, `${TableName.Users}.id`)
        .where(`${TableName.UserGroupMembership}.groupId`, groupId)
        .select<{ id: string; userId: string; email: string | null; username: string; createdAt: Date }[]>(
          `${TableName.UserGroupMembership}.id`,
          `${TableName.UserGroupMembership}.userId`,
          `${TableName.Users}.email`,
          `${TableName.Users}.username`,
          `${TableName.UserGroupMembership}.createdAt`
        );

      const identityRows = await conn(TableName.IdentityGroupMembership)
        .join(TableName.Identity, `${TableName.IdentityGroupMembership}.identityId`, `${TableName.Identity}.id`)
        .where(`${TableName.IdentityGroupMembership}.groupId`, groupId)
        .select<{ id: string; identityId: string; name: string; createdAt: Date }[]>(
          `${TableName.IdentityGroupMembership}.id`,
          `${TableName.IdentityGroupMembership}.identityId`,
          `${TableName.Identity}.name`,
          `${TableName.IdentityGroupMembership}.createdAt`
        );

      return {
        users: userRows.map((row) => ({
          id: row.id,
          memberId: row.userId,
          memberType: "user" as const,
          name: row.username,
          email: row.email,
          createdAt: row.createdAt
        })),
        identities: identityRows.map((row) => ({
          id: row.id,
          memberId: row.identityId,
          memberType: "identity" as const,
          name: row.name,
          createdAt: row.createdAt
        }))
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListGroupMembers" });
    }
  };

  const isMemberInOrg = async (
    orgId: string,
    memberType: "user" | "identity",
    memberId: string,
    tx?: Knex
  ): Promise<boolean> => {
    try {
      const conn = tx || db.replicaNode();
      if (memberType === "user") {
        const row = await conn(TableName.Membership)
          .where({ scopeOrgId: orgId, actorUserId: memberId, scope: "organization" })
          .first();
        return Boolean(row);
      }
      const row = await conn(TableName.Membership)
        .where({ scopeOrgId: orgId, actorIdentityId: memberId, scope: "organization" })
        .first();
      return Boolean(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeIsMemberInOrg" });
    }
  };

  const isMemberInGroup = async (
    groupId: string,
    memberType: "user" | "identity",
    memberId: string,
    tx?: Knex
  ): Promise<boolean> => {
    try {
      const conn = tx || db.replicaNode();
      if (memberType === "user") {
        const row = await conn(TableName.UserGroupMembership).where({ groupId, userId: memberId }).first();
        return Boolean(row);
      }
      const row = await conn(TableName.IdentityGroupMembership).where({ groupId, identityId: memberId }).first();
      return Boolean(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeIsMemberInGroup" });
    }
  };

  const addGroupMember = async (
    groupId: string,
    memberType: "user" | "identity",
    memberId: string,
    tx?: Knex
  ): Promise<{ id: string }> => {
    try {
      const conn = tx || db;
      if (memberType === "user") {
        const [row] = await conn(TableName.UserGroupMembership)
          .insert({ groupId, userId: memberId, isPending: false })
          .returning<{ id: string }[]>(["id"]);
        return row;
      }
      const [row] = await conn(TableName.IdentityGroupMembership)
        .insert({ groupId, identityId: memberId })
        .returning<{ id: string }[]>(["id"]);
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAddGroupMember" });
    }
  };

  const removeGroupMember = async (
    groupId: string,
    memberType: "user" | "identity",
    memberId: string,
    tx?: Knex
  ): Promise<boolean> => {
    try {
      const conn = tx || db;
      if (memberType === "user") {
        const deleted = await conn(TableName.UserGroupMembership).where({ groupId, userId: memberId }).del();
        return deleted > 0;
      }
      const deleted = await conn(TableName.IdentityGroupMembership).where({ groupId, identityId: memberId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeRemoveGroupMember" });
    }
  };

  const listProjectPrivileges = async (
    projectId: string,
    filter?: { actorType?: "user" | "identity"; actorId?: string },
    tx?: Knex
  ): Promise<TAdditionalPrivileges[]> => {
    try {
      const qb = (tx || db.replicaNode())<TAdditionalPrivileges>(TableName.AdditionalPrivilege)
        .where({ projectId })
        .whereNull("folderId")
        .orderBy("createdAt", "desc");

      if (filter?.actorType === "user") {
        void qb.whereNotNull("actorUserId");
        if (filter.actorId) void qb.where({ actorUserId: filter.actorId });
      } else if (filter?.actorType === "identity") {
        void qb.whereNotNull("actorIdentityId");
        if (filter.actorId) void qb.where({ actorIdentityId: filter.actorId });
      } else if (filter?.actorId) {
        void qb.where((builder) => {
          void builder.where({ actorUserId: filter.actorId }).orWhere({ actorIdentityId: filter.actorId });
        });
      }

      return await qb.select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeListProjectPrivileges" });
    }
  };

  const findProjectPrivilegeById = async (
    projectId: string,
    privilegeId: string,
    tx?: Knex
  ): Promise<TAdditionalPrivileges | null> => {
    try {
      const row = await (tx || db.replicaNode())<TAdditionalPrivileges>(TableName.AdditionalPrivilege)
        .where({ id: privilegeId, projectId })
        .whereNull("folderId")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindProjectPrivilegeById" });
    }
  };

  const findProjectPrivilegeByName = async (
    projectId: string,
    actorType: "user" | "identity",
    actorId: string,
    name: string,
    tx?: Knex
  ): Promise<TAdditionalPrivileges | null> => {
    try {
      const row = await (tx || db.replicaNode())<TAdditionalPrivileges>(TableName.AdditionalPrivilege)
        .where({
          projectId,
          name,
          ...(actorType === "user" ? { actorUserId: actorId } : { actorIdentityId: actorId })
        })
        .whereNull("folderId")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeFindProjectPrivilegeByName" });
    }
  };

  const createProjectPrivilege = async (
    data: {
      projectId: string;
      orgId: string;
      name: string;
      actorUserId: string | null;
      actorIdentityId: string | null;
      isTemporary: boolean;
      temporaryMode: string | null;
      temporaryRange: string | null;
      temporaryAccessStartTime: Date | null;
      temporaryAccessEndTime: Date | null;
      permissions: unknown;
    },
    tx?: Knex
  ): Promise<TAdditionalPrivileges> => {
    try {
      const [row] = await (tx || db)<TAdditionalPrivileges>(TableName.AdditionalPrivilege)
        .insert({
          projectId: data.projectId,
          orgId: data.orgId,
          name: data.name,
          actorUserId: data.actorUserId,
          actorIdentityId: data.actorIdentityId,
          isTemporary: data.isTemporary,
          temporaryMode: data.temporaryMode,
          temporaryRange: data.temporaryRange,
          temporaryAccessStartTime: data.temporaryAccessStartTime,
          temporaryAccessEndTime: data.temporaryAccessEndTime,
          permissions: JSON.stringify(data.permissions) as unknown
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeCreateProjectPrivilege" });
    }
  };

  const updateProjectPrivilege = async (
    privilegeId: string,
    data: Partial<{
      name: string;
      isTemporary: boolean;
      temporaryMode: string | null;
      temporaryRange: string | null;
      temporaryAccessStartTime: Date | null;
      temporaryAccessEndTime: Date | null;
      permissions: unknown;
    }>,
    tx?: Knex
  ): Promise<TAdditionalPrivileges> => {
    try {
      const payload: Record<string, unknown> = { updatedAt: new Date() };
      if (data.name !== undefined) payload.name = data.name;
      if (data.isTemporary !== undefined) payload.isTemporary = data.isTemporary;
      if (data.temporaryMode !== undefined) payload.temporaryMode = data.temporaryMode;
      if (data.temporaryRange !== undefined) payload.temporaryRange = data.temporaryRange;
      if (data.temporaryAccessStartTime !== undefined) {
        payload.temporaryAccessStartTime = data.temporaryAccessStartTime;
      }
      if (data.temporaryAccessEndTime !== undefined) payload.temporaryAccessEndTime = data.temporaryAccessEndTime;
      if (data.permissions !== undefined) payload.permissions = JSON.stringify(data.permissions);

      const [row] = await (tx || db)<TAdditionalPrivileges>(TableName.AdditionalPrivilege)
        .where({ id: privilegeId })
        .update(payload)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeUpdateProjectPrivilege" });
    }
  };

  const deleteProjectPrivilege = async (privilegeId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(TableName.AdditionalPrivilege).where({ id: privilegeId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeDeleteProjectPrivilege" });
    }
  };

  return {
    listProjectRoles,
    findProjectRoleById,
    findProjectRoleBySlug,
    countRoleAssignments,
    listProjectRoleAssignments,
    findProjectMembership,
    createProjectMembership,
    findMembershipCustomRole,
    assignCustomRoleToMembership,
    listOrgRoleAssignments,
    findOrgMembership,
    createOrgMembership,
    unassignCustomRoleFromMembership,
    createProjectRole,
    updateProjectRole,
    deleteProjectRole,
    listOrgRoles,
    findOrgRoleById,
    findOrgRoleBySlug,
    createOrgRole,
    updateOrgRole,
    deleteOrgRole,
    listGroupsByOrg,
    findGroupById,
    findGroupBySlug,
    findGroupByName,
    createGroup,
    updateGroup,
    deleteGroup,
    listGroupMembers,
    isMemberInOrg,
    isMemberInGroup,
    addGroupMember,
    removeGroupMember,
    listProjectPrivileges,
    findProjectPrivilegeById,
    findProjectPrivilegeByName,
    createProjectPrivilege,
    updateProjectPrivilege,
    deleteProjectPrivilege
  };
};
