import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName } from "@app/db/schemas";
import { DatabaseError } from "@app/lib/errors";

import { TCeLdapConfigRow } from "./ldap-sso-ce-types";

const CE_LDAP_CONFIGS_TABLE = "ce_ldap_configs";

export type TCeLdapConfigUpsertData = {
  isActive: boolean;
  url: string;
  bindDN: string;
  encryptedBindPass?: Buffer;
  searchBase: string;
  searchFilter: string;
  uniqueUserAttribute: string;
  emailAttribute: string;
  firstNameAttribute: string;
  lastNameAttribute: string;
  groupSearchBase: string | null;
  groupSearchFilter: string;
  groupNameAttribute: string;
  caCert: string | null;
  tlsRejectUnauthorized: boolean;
  allowedEmailDomains: string[];
  autoProvisionUsers: boolean;
  manageGroupMemberships: boolean;
  useStartTls?: boolean;
  enforceSso?: boolean;
  resolveNestedGroups?: boolean;
  pruneRemovedGroupMemberships?: boolean;
  periodicSyncEnabled?: boolean;
  syncIntervalMinutes?: number;
};

type TRawCeLdapConfigRow = Omit<TCeLdapConfigRow, "allowedEmailDomains"> & {
  allowedEmailDomains: string[] | string | null;
};

const normalizeRow = (row: TRawCeLdapConfigRow): TCeLdapConfigRow => {
  let domains: string[] = [];
  if (Array.isArray(row.allowedEmailDomains)) {
    domains = row.allowedEmailDomains.map(String);
  } else if (typeof row.allowedEmailDomains === "string") {
    try {
      const parsed: unknown = JSON.parse(row.allowedEmailDomains);
      if (Array.isArray(parsed)) {
        domains = parsed.map(String);
      }
    } catch {
      domains = [];
    }
  }
  return {
    ...row,
    allowedEmailDomains: domains
  };
};

export type TLdapSsoCeDALFactory = ReturnType<typeof ldapSsoCeDALFactory>;

export const ldapSsoCeDALFactory = (db: TDbClient) => {
  const findByOrgId = async (orgId: string, tx?: Knex): Promise<TCeLdapConfigRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TRawCeLdapConfigRow>(CE_LDAP_CONFIGS_TABLE)
        .where({ orgId })
        .first();
      return row ? normalizeRow(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "FindCeLdapConfigByOrgId" });
    }
  };

  const findActiveByOrgSlug = async (
    orgSlug: string,
    tx?: Knex
  ): Promise<{ config: TCeLdapConfigRow; org: { id: string; slug: string; name: string } } | null> => {
    try {
      const org = await (tx || db.replicaNode())(TableName.Organization)
        .where({ slug: orgSlug })
        .first<{ id: string; slug: string; name: string }>("id", "slug", "name");
      if (!org) return null;

      const row = await (tx || db.replicaNode())<TRawCeLdapConfigRow>(CE_LDAP_CONFIGS_TABLE)
        .where({ orgId: org.id, isActive: true })
        .first();
      if (!row) return null;

      return { config: normalizeRow(row), org };
    } catch (error) {
      throw new DatabaseError({ error, name: "FindActiveCeLdapConfigByOrgSlug" });
    }
  };

  const upsertByOrgId = async (
    orgId: string,
    data: TCeLdapConfigUpsertData,
    tx?: Knex
  ): Promise<TCeLdapConfigRow> => {
    try {
      const conn = tx || db;
      const existing = await conn<TRawCeLdapConfigRow>(CE_LDAP_CONFIGS_TABLE)
        .where({ orgId })
        .first();

      const serializedDomains = JSON.stringify(data.allowedEmailDomains);

      if (existing) {
        const updatePayload: Record<string, unknown> = {
          isActive: data.isActive,
          url: data.url,
          bindDN: data.bindDN,
          searchBase: data.searchBase,
          searchFilter: data.searchFilter,
          uniqueUserAttribute: data.uniqueUserAttribute,
          emailAttribute: data.emailAttribute,
          firstNameAttribute: data.firstNameAttribute,
          lastNameAttribute: data.lastNameAttribute,
          groupSearchBase: data.groupSearchBase,
          groupSearchFilter: data.groupSearchFilter,
          groupNameAttribute: data.groupNameAttribute,
          caCert: data.caCert,
          tlsRejectUnauthorized: data.tlsRejectUnauthorized,
          allowedEmailDomains: serializedDomains,
          autoProvisionUsers: data.autoProvisionUsers,
          manageGroupMemberships: data.manageGroupMemberships,
          updatedAt: new Date()
        };
        if (data.encryptedBindPass !== undefined) {
          updatePayload.encryptedBindPass = data.encryptedBindPass;
        }
        const [updated] = await conn<TRawCeLdapConfigRow>(CE_LDAP_CONFIGS_TABLE)
          .where({ orgId })
          .update(updatePayload)
          .returning("*");
        return normalizeRow(updated);
      }

      if (!data.encryptedBindPass) {
        throw new Error("encryptedBindPass is required when creating a new CE LDAP configuration");
      }

      const [created] = await conn<TRawCeLdapConfigRow>(CE_LDAP_CONFIGS_TABLE)
        .insert({
          orgId,
          isActive: data.isActive,
          url: data.url,
          bindDN: data.bindDN,
          encryptedBindPass: data.encryptedBindPass,
          searchBase: data.searchBase,
          searchFilter: data.searchFilter,
          uniqueUserAttribute: data.uniqueUserAttribute,
          emailAttribute: data.emailAttribute,
          firstNameAttribute: data.firstNameAttribute,
          lastNameAttribute: data.lastNameAttribute,
          groupSearchBase: data.groupSearchBase,
          groupSearchFilter: data.groupSearchFilter,
          groupNameAttribute: data.groupNameAttribute,
          caCert: data.caCert,
          tlsRejectUnauthorized: data.tlsRejectUnauthorized,
          allowedEmailDomains: serializedDomains,
          autoProvisionUsers: data.autoProvisionUsers,
          manageGroupMemberships: data.manageGroupMemberships
        })
        .returning("*");
      return normalizeRow(created);
    } catch (error) {
      throw new DatabaseError({ error, name: "UpsertCeLdapConfig" });
    }
  };

  const deleteByOrgId = async (orgId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deletedCount = await (tx || db)(CE_LDAP_CONFIGS_TABLE).where({ orgId }).del();
      return deletedCount > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "DeleteCeLdapConfig" });
    }
  };

  const listLdapAliasMembers = async (orgId: string): Promise<{ userId: string; externalId: string }[]> => {
    try {
      return await db
        .replicaNode()(TableName.UserAliases)
        .join(TableName.Membership, `${TableName.Membership}.actorUserId`, `${TableName.UserAliases}.userId`)
        .where(`${TableName.UserAliases}.orgId`, orgId)
        .where(`${TableName.UserAliases}.aliasType`, "ldap")
        .where(`${TableName.Membership}.scope`, "organization")
        .where(`${TableName.Membership}.scopeOrgId`, orgId)
        .where(`${TableName.Membership}.isActive`, true)
        .select<{ userId: string; externalId: string }[]>(
          `${TableName.UserAliases}.userId as userId`,
          `${TableName.UserAliases}.externalId as externalId`
        )
        .orderBy(`${TableName.UserAliases}.userId`, "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "ListCeLdapAliasMembers" });
    }
  };

  const listOrgGroups = async (orgId: string): Promise<{ id: string; slug: string; name: string }[]> => {
    try {
      return await db
        .replicaNode()(TableName.Groups)
        .where({ orgId })
        .select<{ id: string; slug: string; name: string }[]>("id", "slug", "name");
    } catch (error) {
      throw new DatabaseError({ error, name: "ListCeLdapOrgGroups" });
    }
  };

  const listUserGroupLinks = async (
    orgId: string,
    userIds: string[]
  ): Promise<{ userId: string; groupId: string }[]> => {
    if (userIds.length === 0) return [];
    try {
      return await db
        .replicaNode()(TableName.UserGroupMembership)
        .join(TableName.Groups, `${TableName.Groups}.id`, `${TableName.UserGroupMembership}.groupId`)
        .where(`${TableName.Groups}.orgId`, orgId)
        .whereIn(`${TableName.UserGroupMembership}.userId`, userIds)
        .select<{ userId: string; groupId: string }[]>(
          `${TableName.UserGroupMembership}.userId as userId`,
          `${TableName.UserGroupMembership}.groupId as groupId`
        );
    } catch (error) {
      throw new DatabaseError({ error, name: "ListCeLdapUserGroupLinks" });
    }
  };

  const applyGroupMembershipChanges = async (
    orgId: string,
    userId: string,
    changes: { toAdd: string[]; toRemove: string[] }
  ): Promise<void> => {
    try {
      await db.transaction(async (tx) => {
        if (changes.toRemove.length > 0) {
          await tx(TableName.UserGroupMembership)
            .where({ userId })
            .whereIn("groupId", changes.toRemove)
            .whereIn("groupId", tx(TableName.Groups).where({ orgId }).select("id"))
            .del();
        }
        if (changes.toAdd.length > 0) {
          const orgGroupIds = await tx(TableName.Groups)
            .where({ orgId })
            .whereIn("id", changes.toAdd)
            .select<{ id: string }[]>("id");
          if (orgGroupIds.length > 0) {
            await tx(TableName.UserGroupMembership).insert(
              orgGroupIds.map(({ id }) => ({ groupId: id, userId, isPending: false }))
            );
          }
        }
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "ApplyCeLdapGroupMembershipChanges" });
    }
  };

  const markGroupSynced = async (orgId: string, at: Date): Promise<void> => {
    try {
      await db(CE_LDAP_CONFIGS_TABLE).where({ orgId }).update({ lastGroupSyncAt: at });
    } catch (error) {
      throw new DatabaseError({ error, name: "MarkCeLdapGroupSynced" });
    }
  };

  const listPeriodicSyncCandidates = async (): Promise<
    { orgId: string; syncIntervalMinutes: number; lastGroupSyncAt: Date | null }[]
  > => {
    try {
      return await db
        .replicaNode()(CE_LDAP_CONFIGS_TABLE)
        .where({ isActive: true, periodicSyncEnabled: true, manageGroupMemberships: true })
        .select<{ orgId: string; syncIntervalMinutes: number; lastGroupSyncAt: Date | null }[]>(
          "orgId",
          "syncIntervalMinutes",
          "lastGroupSyncAt"
        )
        .orderBy("orgId", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "ListCeLdapPeriodicSyncCandidates" });
    }
  };

  const listActiveHealthTargets = async (): Promise<
    { orgId: string; configId: string; healthStatus: "healthy" | "failed" | null }[]
  > => {
    try {
      return await db
        .replicaNode()(CE_LDAP_CONFIGS_TABLE)
        .where({ isActive: true })
        .select<{ orgId: string; configId: string; healthStatus: "healthy" | "failed" | null }[]>(
          "orgId",
          "id as configId",
          "healthStatus"
        )
        .orderBy("orgId", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "ListCeLdapHealthTargets" });
    }
  };

  const recordHealth = async (
    orgId: string,
    health: { status: "healthy" | "failed"; checkedAt: Date; error: string | null }
  ): Promise<void> => {
    try {
      await db(CE_LDAP_CONFIGS_TABLE)
        .where({ orgId })
        .update({ healthStatus: health.status, healthCheckedAt: health.checkedAt, healthError: health.error });
    } catch (error) {
      throw new DatabaseError({ error, name: "RecordCeLdapHealth" });
    }
  };

  return {
    listActiveHealthTargets,
    recordHealth,
    listLdapAliasMembers,
    listOrgGroups,
    listUserGroupLinks,
    applyGroupMembershipChanges,
    markGroupSynced,
    listPeriodicSyncCandidates,
    findByOrgId,
    findActiveByOrgSlug,
    upsertByOrgId,
    deleteByOrgId
  };
};
