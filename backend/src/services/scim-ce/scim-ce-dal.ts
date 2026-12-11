import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { TableName, TGroups, TUsers } from "@app/db/schemas";
import { EmailDomainStatus } from "@app/ee/services/email-domain/email-domain-types";
import { DatabaseError } from "@app/lib/errors";
import type { TEventEmitter } from "@app/lib/knex/event-emitter";

import { buildAliasExistsClause, latestScimExternalIdSql, SCIM_USER_ALIAS_TYPE } from "./scim-ce-alias-fns";
import { TScimPrerequisiteState } from "./scim-ce-fns";
import { ScimUserDeactivatedEventV1 } from "./scim-ce-events";

import {
  TCeScimEventRow,
  TCeScimTokenRow,
  TScimGroupMemberRecord,
  TScimGroupRecord,
  TScimUserRecord
} from "./scim-ce-types";

const CE_SCIM_TOKENS_TABLE = "ce_scim_tokens";
const CE_SCIM_EXTERNAL_IDS_TABLE = "ce_scim_external_ids";
const CE_SCIM_EVENTS_TABLE = "ce_scim_events";

type TJoinedOrgUserRow = {
  id: string;
  email: string | null;
  username: string;
  firstName: string | null;
  lastName: string | null;
  isActive: boolean;
  externalId: string | null;
  createdAt: Date;
  updatedAt: Date;
};

const mapOrgUserRow = (row: TJoinedOrgUserRow): TScimUserRecord => ({
  id: row.id,
  email: (row.email || row.username).toLowerCase(),
  firstName: row.firstName ?? "",
  lastName: row.lastName ?? "",
  isActive: Boolean(row.isActive),
  externalId: row.externalId ?? null,
  createdAt: new Date(row.createdAt),
  updatedAt: new Date(row.updatedAt)
});

export type TScimCeDALFactory = ReturnType<typeof scimCeDALFactory>;

export const scimCeDALFactory = (db: TDbClient, eventEmitter: TEventEmitter) => {
  const listTokensByOrg = async (orgId: string, tx?: Knex): Promise<TCeScimTokenRow[]> => {
    try {
      return await (tx || db.replicaNode())<TCeScimTokenRow>(CE_SCIM_TOKENS_TABLE)
        .where({ orgId })
        .orderBy("createdAt", "desc")
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimListTokens" });
    }
  };

  const findTokenByHash = async (tokenHash: string, tx?: Knex): Promise<TCeScimTokenRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TCeScimTokenRow>(CE_SCIM_TOKENS_TABLE)
        .where({ tokenHash })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindTokenByHash" });
    }
  };

  const findScimPrerequisiteState = async (orgId: string): Promise<TScimPrerequisiteState> => {
    try {
      const conn = db.replicaNode();
      const [domain, saml, oidc] = await Promise.all([
        conn(TableName.EmailDomains).where({ orgId, status: EmailDomainStatus.Verified }).first<{ id: string }>("id"),
        conn("ce_saml_configs").where({ orgId, isActive: true }).first<{ id: string }>("id"),
        conn("ce_oauth2_configs")
          .where({ orgId, isActive: true, protocolMode: "oidc" })
          .first<{ id: string }>("id")
      ]);
      return {
        hasVerifiedEmailDomain: Boolean(domain),
        hasActiveSaml: Boolean(saml),
        hasActiveOidc: Boolean(oidc)
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindPrerequisiteState" });
    }
  };

  const findEmailChangeContext = async (
    orgId: string,
    userId: string,
    newEmail: string
  ): Promise<{ authEnforced: boolean; verifiedDomains: string[]; occupiedByOtherUser: boolean }> => {
    try {
      const conn = db.replicaNode();
      const normalized = newEmail.trim().toLowerCase();
      const [org, domains, occupant] = await Promise.all([
        conn(TableName.Organization).where({ id: orgId }).first<{ authEnforced: boolean | null }>("authEnforced"),
        conn(TableName.EmailDomains)
          .where({ orgId, status: EmailDomainStatus.Verified })
          .select<{ domain: string }[]>("domain"),
        conn(TableName.Users)
          .whereNot({ id: userId })
          .where((qb) => {
            void qb.whereRaw("LOWER(email) = ?", [normalized]).orWhereRaw("LOWER(username) = ?", [normalized]);
          })
          .first<{ id: string }>("id")
      ]);
      return {
        authEnforced: Boolean(org?.authEnforced),
        verifiedDomains: domains.map((row) => row.domain),
        occupiedByOtherUser: Boolean(occupant)
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindEmailChangeContext" });
    }
  };

  const createToken = async (
    data: {
      orgId: string;
      description: string;
      tokenPrefix: string;
      tokenHash: string;
      ttlDays: number | null;
      expiresAt: Date | null;
      createdByUserId: string | null;
    },
    tx?: Knex
  ): Promise<TCeScimTokenRow> => {
    try {
      const [row] = await (tx || db)<TCeScimTokenRow>(CE_SCIM_TOKENS_TABLE)
        .insert(data)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimCreateToken" });
    }
  };

  const deleteToken = async (orgId: string, tokenId: string, tx?: Knex): Promise<boolean> => {
    try {
      const deleted = await (tx || db)(CE_SCIM_TOKENS_TABLE).where({ id: tokenId, orgId }).del();
      return deleted > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimDeleteToken" });
    }
  };

  const touchTokenLastUsed = async (tokenId: string): Promise<void> => {
    try {
      await db(CE_SCIM_TOKENS_TABLE).where({ id: tokenId }).update({ lastUsedAt: new Date() });
    } catch {
      // Non-critical telemetry update
    }
  };

  const createEvent = async (
    data: {
      orgId: string;
      tokenId: string | null;
      method: string;
      path: string;
      resourceType: "User" | "Group";
      resourceId: string | null;
      statusCode: number;
      summary: string;
    },
    tx?: Knex
  ): Promise<TCeScimEventRow> => {
    try {
      const [row] = await (tx || db)<TCeScimEventRow>(CE_SCIM_EVENTS_TABLE)
        .insert(data)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimCreateEvent" });
    }
  };

  const listEventsByOrg = async (
    orgId: string,
    limit = 50,
    tx?: Knex
  ): Promise<TCeScimEventRow[]> => {
    try {
      return await (tx || db.replicaNode())<TCeScimEventRow>(CE_SCIM_EVENTS_TABLE)
        .where({ orgId })
        .orderBy("createdAt", "desc")
        .limit(limit)
        .select("*");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimListEvents" });
    }
  };

  const upsertUserExternalId = async (
    orgId: string,
    userId: string,
    externalId: string | null | undefined,
    tx?: Knex
  ): Promise<void> => {
    const value = externalId?.trim();
    if (!value) return;
    const conn = tx || db;
    const existing = await conn(TableName.UserAliases)
      .where({ userId, orgId, aliasType: SCIM_USER_ALIAS_TYPE, externalId: value })
      .first<{ id: string }>("id");
    if (existing) return;
    const user = await conn(TableName.Users).where({ id: userId }).first<{ email: string | null }>("email");
    await conn(TableName.UserAliases).insert({
      userId,
      orgId,
      aliasType: SCIM_USER_ALIAS_TYPE,
      externalId: value,
      emails: user?.email ? [user.email] : [],
      isEmailVerified: true
    });
  };

  const upsertExternalId = async (
    orgId: string,
    resourceType: "Group",
    resourceId: string,
    externalId: string | null | undefined,
    tx?: Knex
  ): Promise<void> => {
    if (externalId === undefined) return;
    const conn = tx || db;
    if (externalId === null || !externalId.trim()) {
      await conn(CE_SCIM_EXTERNAL_IDS_TABLE)
        .where({ orgId, resourceType, resourceId })
        .del();
      return;
    }
    const existing = await conn(CE_SCIM_EXTERNAL_IDS_TABLE)
      .where({ orgId, resourceType, resourceId })
      .first<{ id: string }>("id");
    if (existing) {
      await conn(CE_SCIM_EXTERNAL_IDS_TABLE)
        .where({ id: existing.id })
        .update({ externalId: externalId.trim(), updatedAt: new Date() });
    } else {
      await conn(CE_SCIM_EXTERNAL_IDS_TABLE).insert({
        orgId,
        resourceType,
        resourceId,
        externalId: externalId.trim()
      });
    }
  };

  const deleteExternalId = async (
    orgId: string,
    resourceType: "Group",
    resourceId: string,
    tx?: Knex
  ): Promise<void> => {
    await (tx || db)(CE_SCIM_EXTERNAL_IDS_TABLE)
      .where({ orgId, resourceType, resourceId })
      .del();
  };

  const baseOrgUsersQuery = (conn: Knex, orgId: string) =>
    conn(TableName.Membership)
      .join(TableName.Users, `${TableName.Membership}.actorUserId`, `${TableName.Users}.id`)
      .where(`${TableName.Membership}.scope`, "organization")
      .where(`${TableName.Membership}.scopeOrgId`, orgId)
      .whereNotNull(`${TableName.Membership}.actorUserId`)
      .select<TJoinedOrgUserRow[]>(
        `${TableName.Users}.id as id`,
        `${TableName.Users}.email as email`,
        `${TableName.Users}.username as username`,
        `${TableName.Users}.firstName as firstName`,
        `${TableName.Users}.lastName as lastName`,
        `${TableName.Membership}.isActive as isActive`,
        conn.raw(`${latestScimExternalIdSql} as "externalId"`, [orgId, SCIM_USER_ALIAS_TYPE]),
        `${TableName.Membership}.createdAt as createdAt`,
        `${TableName.Users}.updatedAt as updatedAt`
      );

  const listOrgUsers = async (
    orgId: string,
    opts: { filter?: { attr: string; value: string } | null; startIndex: number; count: number }
  ): Promise<{ users: TScimUserRecord[]; totalResults: number }> => {
    try {
      const conn = db.replicaNode();
      const orderBy = [
        { column: `${TableName.Membership}.createdAt`, order: "asc" as const },
        { column: `${TableName.Users}.id`, order: "asc" as const }
      ];
      const loadByEmail = (value: string): Promise<TJoinedOrgUserRow[]> =>
        baseOrgUsersQuery(conn, orgId)
          .whereRaw(`LOWER(COALESCE(${TableName.Users}.email, ${TableName.Users}.username)) = ?`, [
            value.toLowerCase()
          ])
          .orderBy(orderBy);
      const loadByAlias = (value: string): Promise<TJoinedOrgUserRow[]> => {
        const clause = buildAliasExistsClause(orgId, value);
        return baseOrgUsersQuery(conn, orgId).whereRaw(clause.sql, clause.bindings).orderBy(orderBy);
      };

      let allRows: TJoinedOrgUserRow[];
      if (!opts.filter) {
        allRows = await baseOrgUsersQuery(conn, orgId).orderBy(orderBy);
      } else if (opts.filter.attr === "externalid") {
        allRows = await loadByAlias(opts.filter.value);
      } else {
        allRows = await loadByEmail(opts.filter.value);
        if (allRows.length === 0 && opts.filter.attr === "username") {
          allRows = await loadByAlias(opts.filter.value);
        }
      }
      const totalResults = allRows.length;
      const offset = Math.max(0, opts.startIndex - 1);
      const sliced = allRows.slice(offset, offset + opts.count).map(mapOrgUserRow);
      return { users: sliced, totalResults };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimListOrgUsers" });
    }
  };

  const findOrgUserById = async (
    orgId: string,
    userId: string,
    tx?: Knex
  ): Promise<TScimUserRecord | null> => {
    try {
      const row = await baseOrgUsersQuery(tx || db.replicaNode(), orgId)
        .andWhere(`${TableName.Users}.id`, userId)
        .first();
      return row ? mapOrgUserRow(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindOrgUserById" });
    }
  };

  const findOrgUserByEmail = async (
    orgId: string,
    email: string,
    tx?: Knex
  ): Promise<TScimUserRecord | null> => {
    try {
      const row = await baseOrgUsersQuery(tx || db.replicaNode(), orgId)
        .andWhereRaw(`LOWER(COALESCE(${TableName.Users}.email, ${TableName.Users}.username)) = ?`, [
          email.toLowerCase()
        ])
        .first();
      return row ? mapOrgUserRow(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindOrgUserByEmail" });
    }
  };

  const createOrLinkOrgUser = async (
    orgId: string,
    data: {
      email: string;
      firstName: string;
      lastName: string;
      isActive: boolean;
      externalId?: string | null;
    }
  ): Promise<TScimUserRecord> => {
    try {
      return await db.transaction(async (tx) => {
        const normalizedEmail = data.email.trim().toLowerCase();
        let user = await tx<TUsers>(TableName.Users)
          .whereRaw("LOWER(email) = ?", [normalizedEmail])
          .first();

        if (!user) {
          const [created] = await tx<TUsers>(TableName.Users)
            .insert({
              email: normalizedEmail,
              username: normalizedEmail,
              firstName: data.firstName || normalizedEmail.split("@")[0],
              lastName: data.lastName,
              authMethods: [],
              isAccepted: true,
              isEmailVerified: true,
              isGhost: false
            })
            .returning("*");
          user = created;
        }

        const orgRow = await tx(TableName.Organization)
          .where({ id: orgId })
          .first<{ defaultMembershipRole?: string | null }>("defaultMembershipRole");
        const resolvedRole = orgRow?.defaultMembershipRole?.trim() || "member";

        const [membership] = await tx(TableName.Membership)
          .insert({
            scope: "organization",
            scopeOrgId: orgId,
            actorUserId: user.id,
            status: "accepted",
            isActive: data.isActive
          })
          .returning<{ id: string }[]>(["id"]);

        await tx(TableName.MembershipRole).insert({
          membershipId: membership.id,
          role: resolvedRole,
          isTemporary: false
        });

        await upsertUserExternalId(orgId, user.id, data.externalId, tx);

        const loaded = await findOrgUserById(orgId, user.id, tx);
        if (!loaded) {
          throw new Error("Failed to load created SCIM user");
        }
        return loaded;
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimCreateOrLinkOrgUser" });
    }
  };

  const updateOrgUser = async (
    orgId: string,
    userId: string,
    updates: {
      firstName?: string;
      lastName?: string;
      email?: string;
      isActive?: boolean;
      externalId?: string | null;
    }
  ): Promise<TScimUserRecord | null> => {
    try {
      return await db.transaction(async (tx) => {
        const existing = await findOrgUserById(orgId, userId, tx);
        if (!existing) return null;

        const userUpdates: Partial<TUsers> = {};
        if (updates.firstName !== undefined) userUpdates.firstName = updates.firstName;
        if (updates.lastName !== undefined) userUpdates.lastName = updates.lastName;
        if (updates.email !== undefined) {
          const normalized = updates.email.trim().toLowerCase();
          userUpdates.email = normalized;
          userUpdates.username = normalized;
        }
        if (Object.keys(userUpdates).length > 0) {
          await tx<TUsers>(TableName.Users)
            .where({ id: userId })
            .update({ ...userUpdates, updatedAt: new Date() });
        }

        if (updates.isActive !== undefined) {
          await tx(TableName.Membership)
            .where({ scope: "organization", scopeOrgId: orgId, actorUserId: userId })
            .update({ isActive: updates.isActive });
          if (updates.isActive === false) {
            await eventEmitter.emit([ScimUserDeactivatedEventV1.build({ organizationId: orgId, userId })], tx);
          }
        }

        if (updates.externalId !== undefined) {
          await upsertUserExternalId(orgId, userId, updates.externalId, tx);
        }

        return findOrgUserById(orgId, userId, tx);
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimUpdateOrgUser" });
    }
  };

  const removeOrgUser = async (orgId: string, userId: string): Promise<boolean> => {
    try {
      return await db.transaction(async (tx) => {
        const orgGroups = await tx<TGroups>(TableName.Groups)
          .where({ orgId })
          .select<{ id: string }[]>("id");
        const groupIds = orgGroups.map((g) => g.id);
        if (groupIds.length > 0) {
          await tx(TableName.UserGroupMembership)
            .where({ userId })
            .whereIn("groupId", groupIds)
            .del();
        }

        const deleted = await tx(TableName.Membership)
          .where({ scope: "organization", scopeOrgId: orgId, actorUserId: userId })
          .del();

        return deleted > 0;
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimRemoveOrgUser" });
    }
  };

  const loadGroupMembers = async (
    groupIds: string[],
    tx?: Knex
  ): Promise<Map<string, TScimGroupMemberRecord[]>> => {
    const map = new Map<string, TScimGroupMemberRecord[]>();
    if (groupIds.length === 0) return map;
    const rows = await (tx || db.replicaNode())(TableName.UserGroupMembership)
      .join(TableName.Users, `${TableName.UserGroupMembership}.userId`, `${TableName.Users}.id`)
      .whereIn(`${TableName.UserGroupMembership}.groupId`, groupIds)
      .select<{ groupId: string; userId: string; email: string | null; username: string }[]>(
        `${TableName.UserGroupMembership}.groupId as groupId`,
        `${TableName.UserGroupMembership}.userId as userId`,
        `${TableName.Users}.email as email`,
        `${TableName.Users}.username as username`
      );
    for (const row of rows) {
      const list = map.get(row.groupId) ?? [];
      list.push({ userId: row.userId, email: (row.email || row.username).toLowerCase() });
      map.set(row.groupId, list);
    }
    return map;
  };

  const listOrgGroups = async (
    orgId: string,
    opts: { filter?: { attr: string; value: string } | null; startIndex: number; count: number }
  ): Promise<{ groups: TScimGroupRecord[]; totalResults: number }> => {
    try {
      const conn = db.replicaNode();
      let query = conn(TableName.Groups)
        .leftJoin(CE_SCIM_EXTERNAL_IDS_TABLE, function joinExt() {
          this.on(`${CE_SCIM_EXTERNAL_IDS_TABLE}.resourceId`, "=", `${TableName.Groups}.id`)
            .andOnVal(`${CE_SCIM_EXTERNAL_IDS_TABLE}.orgId`, "=", orgId)
            .andOnVal(`${CE_SCIM_EXTERNAL_IDS_TABLE}.resourceType`, "=", "Group");
        })
        .where(`${TableName.Groups}.orgId`, orgId)
        .select<
          Array<{
            id: string;
            name: string;
            slug: string;
            externalId: string | null;
            createdAt: Date;
            updatedAt: Date;
          }>
        >(
          `${TableName.Groups}.id as id`,
          `${TableName.Groups}.name as name`,
          `${TableName.Groups}.slug as slug`,
          `${CE_SCIM_EXTERNAL_IDS_TABLE}.externalId as externalId`,
          `${TableName.Groups}.createdAt as createdAt`,
          `${TableName.Groups}.updatedAt as updatedAt`
        );

      if (opts.filter) {
        const lowerVal = opts.filter.value.toLowerCase();
        if (opts.filter.attr === "displayname") {
          query = query.whereRaw(`LOWER(${TableName.Groups}.name) = ?`, [lowerVal]);
        } else if (opts.filter.attr === "externalid") {
          query = query.whereRaw(`LOWER(${CE_SCIM_EXTERNAL_IDS_TABLE}."externalId") = ?`, [lowerVal]);
        }
      }

      const allRows = await query.orderBy(`${TableName.Groups}.createdAt`, "asc");
      const totalResults = allRows.length;
      const offset = Math.max(0, opts.startIndex - 1);
      const sliced = allRows.slice(offset, offset + opts.count);
      const memberMap = await loadGroupMembers(sliced.map((g) => g.id));

      return {
        groups: sliced.map((row) => ({
          id: row.id,
          name: row.name,
          slug: row.slug,
          externalId: row.externalId ?? null,
          members: memberMap.get(row.id) ?? [],
          createdAt: new Date(row.createdAt),
          updatedAt: new Date(row.updatedAt)
        })),
        totalResults
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimListOrgGroups" });
    }
  };

  const findOrgGroupById = async (
    orgId: string,
    groupId: string,
    tx?: Knex
  ): Promise<TScimGroupRecord | null> => {
    try {
      const conn = tx || db.replicaNode();
      const row = await conn(TableName.Groups)
        .leftJoin(CE_SCIM_EXTERNAL_IDS_TABLE, function joinExt() {
          this.on(`${CE_SCIM_EXTERNAL_IDS_TABLE}.resourceId`, "=", `${TableName.Groups}.id`)
            .andOnVal(`${CE_SCIM_EXTERNAL_IDS_TABLE}.orgId`, "=", orgId)
            .andOnVal(`${CE_SCIM_EXTERNAL_IDS_TABLE}.resourceType`, "=", "Group");
        })
        .where({
          [`${TableName.Groups}.id`]: groupId,
          [`${TableName.Groups}.orgId`]: orgId
        })
        .first<{
          id: string;
          name: string;
          slug: string;
          externalId: string | null;
          createdAt: Date;
          updatedAt: Date;
        }>(
          `${TableName.Groups}.id as id`,
          `${TableName.Groups}.name as name`,
          `${TableName.Groups}.slug as slug`,
          `${CE_SCIM_EXTERNAL_IDS_TABLE}.externalId as externalId`,
          `${TableName.Groups}.createdAt as createdAt`,
          `${TableName.Groups}.updatedAt as updatedAt`
        );
      if (!row) return null;
      const memberMap = await loadGroupMembers([row.id], tx);
      return {
        id: row.id,
        name: row.name,
        slug: row.slug,
        externalId: row.externalId ?? null,
        members: memberMap.get(row.id) ?? [],
        createdAt: new Date(row.createdAt),
        updatedAt: new Date(row.updatedAt)
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindOrgGroupById" });
    }
  };

  const findOrgGroupByNameOrSlug = async (
    orgId: string,
    name: string,
    slug: string,
    excludeGroupId?: string,
    tx?: Knex
  ): Promise<TGroups | null> => {
    try {
      let query = (tx || db.replicaNode())<TGroups>(TableName.Groups)
        .where({ orgId })
        .andWhere((qb) => {
          void qb.whereRaw("LOWER(name) = ?", [name.toLowerCase()]).orWhere({ slug });
        });
      if (excludeGroupId) {
        query = query.andWhereNot({ id: excludeGroupId });
      }
      const row = await query.first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimFindOrgGroupByNameOrSlug" });
    }
  };

  const filterValidOrgUserIds = async (
    orgId: string,
    userIds: string[],
    tx: Knex
  ): Promise<string[]> => {
    const unique = Array.from(new Set(userIds.filter(Boolean)));
    if (unique.length === 0) return [];
    const rows = await tx(TableName.Membership)
      .where({ scope: "organization", scopeOrgId: orgId })
      .whereIn("actorUserId", unique)
      .select<{ actorUserId: string }[]>("actorUserId");
    return rows.map((r) => r.actorUserId);
  };

  const createOrgGroup = async (
    orgId: string,
    data: { name: string; slug: string; externalId?: string | null; memberUserIds: string[] }
  ): Promise<TScimGroupRecord> => {
    try {
      return await db.transaction(async (tx) => {
        const [created] = await tx<TGroups>(TableName.Groups)
          .insert({
            orgId,
            name: data.name,
            slug: data.slug
          })
          .returning("*");

        await upsertExternalId(orgId, "Group", created.id, data.externalId, tx);

        const validUserIds = await filterValidOrgUserIds(orgId, data.memberUserIds, tx);
        if (validUserIds.length > 0) {
          await tx(TableName.UserGroupMembership).insert(
            validUserIds.map((userId) => ({
              groupId: created.id,
              userId
            }))
          );
        }

        const loaded = await findOrgGroupById(orgId, created.id, tx);
        if (!loaded) throw new Error("Failed to load created SCIM group");
        return loaded;
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimCreateOrgGroup" });
    }
  };

  const updateOrgGroup = async (
    orgId: string,
    groupId: string,
    updates: {
      name?: string;
      slug?: string;
      externalId?: string | null;
      replaceMemberUserIds?: string[];
      addMemberUserIds?: string[];
      removeMemberUserIds?: string[];
    }
  ): Promise<TScimGroupRecord | null> => {
    try {
      return await db.transaction(async (tx) => {
        const existing = await findOrgGroupById(orgId, groupId, tx);
        if (!existing) return null;

        const groupPatch: Partial<TGroups> = {};
        if (updates.name !== undefined) groupPatch.name = updates.name;
        if (updates.slug !== undefined) groupPatch.slug = updates.slug;
        if (Object.keys(groupPatch).length > 0) {
          await tx<TGroups>(TableName.Groups)
            .where({ id: groupId, orgId })
            .update({ ...groupPatch, updatedAt: new Date() });
        }

        if (updates.externalId !== undefined) {
          await upsertExternalId(orgId, "Group", groupId, updates.externalId, tx);
        }

        if (updates.replaceMemberUserIds !== undefined) {
          await tx(TableName.UserGroupMembership).where({ groupId }).del();
          const valid = await filterValidOrgUserIds(orgId, updates.replaceMemberUserIds, tx);
          if (valid.length > 0) {
            await tx(TableName.UserGroupMembership).insert(
              valid.map((userId) => ({ groupId, userId }))
            );
          }
        }

        if (updates.addMemberUserIds && updates.addMemberUserIds.length > 0) {
          const valid = await filterValidOrgUserIds(orgId, updates.addMemberUserIds, tx);
          const currentRows = await tx(TableName.UserGroupMembership)
            .where({ groupId })
            .select<{ userId: string }[]>("userId");
          const currentSet = new Set(currentRows.map((r) => r.userId));
          const toInsert = valid.filter((uid) => !currentSet.has(uid));
          if (toInsert.length > 0) {
            await tx(TableName.UserGroupMembership).insert(
              toInsert.map((userId) => ({ groupId, userId }))
            );
          }
        }

        if (updates.removeMemberUserIds && updates.removeMemberUserIds.length > 0) {
          await tx(TableName.UserGroupMembership)
            .where({ groupId })
            .whereIn("userId", updates.removeMemberUserIds)
            .del();
        }

        return findOrgGroupById(orgId, groupId, tx);
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimUpdateOrgGroup" });
    }
  };

  const deleteOrgGroup = async (orgId: string, groupId: string): Promise<boolean> => {
    try {
      return await db.transaction(async (tx) => {
        const deleted = await tx(TableName.Groups).where({ id: groupId, orgId }).del();
        await deleteExternalId(orgId, "Group", groupId, tx);
        return deleted > 0;
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeScimDeleteOrgGroup" });
    }
  };

  return {
    listTokensByOrg,
    findTokenByHash,
    createToken,
    findScimPrerequisiteState,
    findEmailChangeContext,
    deleteToken,
    touchTokenLastUsed,
    createEvent,
    listEventsByOrg,
    listOrgUsers,
    findOrgUserById,
    findOrgUserByEmail,
    createOrLinkOrgUser,
    updateOrgUser,
    removeOrgUser,
    listOrgGroups,
    findOrgGroupById,
    findOrgGroupByNameOrSlug,
    createOrgGroup,
    updateOrgGroup,
    deleteOrgGroup
  };
};
