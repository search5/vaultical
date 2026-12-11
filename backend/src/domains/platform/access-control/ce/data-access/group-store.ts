import { AccessScope, TableName, TGroups } from "@app/db/schemas";
import { TStoreConnection } from "@app/domains/lib/data-access";
import { DatabaseError } from "@app/lib/errors";

import { TGroupStore, TOrgGroup } from "../services/dependencies";

type TOrgGroupRow = {
  membershipId: string;
  roleRowId: string;
  role: string;
  customRoleId: string | null;
  isTemporary: boolean | null;
  temporaryAccessEndTime: Date | null;
  customRoleSlug: string | null;
  customRoleName: string | null;
  gId: string;
  gOrgId: string;
  gName: string;
  gSlug: string;
  gCreatedAt: Date;
  gUpdatedAt: Date;
};

export class GroupStore implements TGroupStore {
  constructor(private readonly connection: TStoreConnection) {}

  async findOwnedForUpdate({ orgId, groupId }: { orgId: string; groupId: string }) {
    try {
      const [group] = (await this.connection
        .writer()(TableName.Groups)
        .where({ id: groupId, orgId })
        .forUpdate()) as TGroups[];
      return group ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "Lock group" });
    }
  }

  async isNameOrSlugTaken({
    orgId,
    name,
    slug,
    exceptGroupId
  }: {
    orgId: string;
    name: string;
    slug: string;
    exceptGroupId?: string;
  }) {
    try {
      const query = this.connection
        .writer()(TableName.Groups)
        .where({ orgId })
        .where((builder) => void builder.where({ name }).orWhere({ slug }));
      if (exceptGroupId) void query.whereNot({ id: exceptGroupId });
      return Boolean(await query.first());
    } catch (error) {
      throw new DatabaseError({ error, name: "Check group name and slug" });
    }
  }

  async insert(input: { orgId: string; name: string; slug: string }) {
    try {
      const [group] = (await this.connection.writer()(TableName.Groups).insert(input).returning("*")) as TGroups[];
      return group;
    } catch (error) {
      throw new DatabaseError({ error, name: "Insert group" });
    }
  }

  async update(groupId: string, patch: { name?: string; slug?: string }) {
    try {
      const [group] = (await this.connection
        .writer()(TableName.Groups)
        .where({ id: groupId })
        .update(patch)
        .returning("*")) as TGroups[];
      return group;
    } catch (error) {
      throw new DatabaseError({ error, name: "Update group" });
    }
  }

  async findOrgGroup({ orgId, groupId }: { orgId: string; groupId: string }): Promise<TOrgGroup | null> {
    try {
      const rows = (await this.connection
        .reader()(TableName.Membership)
        .join(TableName.Groups, `${TableName.Groups}.id`, `${TableName.Membership}.actorGroupId`)
        .join(TableName.MembershipRole, `${TableName.MembershipRole}.membershipId`, `${TableName.Membership}.id`)
        .leftJoin(TableName.Role, `${TableName.Role}.id`, `${TableName.MembershipRole}.customRoleId`)
        .where(`${TableName.Membership}.scope`, AccessScope.Organization)
        .where(`${TableName.Membership}.scopeOrgId`, orgId)
        .where(`${TableName.Membership}.actorGroupId`, groupId)
        .select(
          `${TableName.Membership}.id as membershipId`,
          `${TableName.MembershipRole}.id as roleRowId`,
          `${TableName.MembershipRole}.role`,
          `${TableName.MembershipRole}.customRoleId`,
          `${TableName.MembershipRole}.isTemporary`,
          `${TableName.MembershipRole}.temporaryAccessEndTime`,
          `${TableName.Role}.slug as customRoleSlug`,
          `${TableName.Role}.name as customRoleName`,
          `${TableName.Groups}.id as gId`,
          `${TableName.Groups}.orgId as gOrgId`,
          `${TableName.Groups}.name as gName`,
          `${TableName.Groups}.slug as gSlug`,
          `${TableName.Groups}.createdAt as gCreatedAt`,
          `${TableName.Groups}.updatedAt as gUpdatedAt`
        )) as TOrgGroupRow[];
      if (!rows.length) return null;
      const [first] = rows;
      return {
        group: {
          id: first.gId,
          orgId: first.gOrgId,
          name: first.gName,
          slug: first.gSlug,
          createdAt: first.gCreatedAt,
          updatedAt: first.gUpdatedAt
        } as TGroups,
        membershipId: first.membershipId,
        roles: rows.map((row) => ({
          id: row.roleRowId,
          role: row.role,
          customRoleId: row.customRoleId ?? null,
          customRoleSlug: row.customRoleSlug ?? null,
          customRoleName: row.customRoleName ?? null,
          isTemporary: Boolean(row.isTemporary),
          temporaryAccessEndTime: row.temporaryAccessEndTime ?? null
        }))
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "Find org group" });
    }
  }

  async listOrgGroups(orgId: string) {
    try {
      const rows = (await this.connection
        .reader()(TableName.Membership)
        .join(TableName.Groups, `${TableName.Groups}.id`, `${TableName.Membership}.actorGroupId`)
        .join(TableName.MembershipRole, `${TableName.MembershipRole}.membershipId`, `${TableName.Membership}.id`)
        .where(`${TableName.Membership}.scope`, AccessScope.Organization)
        .where(`${TableName.Membership}.scopeOrgId`, orgId)
        .select(
          `${TableName.Groups}.*`,
          `${TableName.MembershipRole}.role`,
          `${TableName.MembershipRole}.customRoleId as roleId`
        )
        .orderBy(`${TableName.Groups}.name`)) as (TGroups & { role: string; roleId: string | null })[];
      return rows;
    } catch (error) {
      throw new DatabaseError({ error, name: "List org groups" });
    }
  }
}
