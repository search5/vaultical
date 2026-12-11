import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

import { parseLogTarget } from "./agent-vault-ce-log-cursor";
import {
  TAvAccessBundleRow,
  TAvAccessBundleRule,
  TAvAuthType,
  TAvMcpTransport,
  TAvServiceType,
  TAvCredentialRow,
  TAvDelegationRow,
  TAvHookRow,
  TAvHookStage,
  TAvHookType,
  TAvOAuthConnectionRow,
  TAvOAuthUserTokenRow,
  TAvProxyCaRow,
  TAvQuotaRow,
  TAvSessionLogRow,
  TAvSessionRow,
  TAvSkillRow,
  TAvUsageRecordRow,
  TAvVariableRow
} from "./agent-vault-ce-types";

const parseJsonArray = <T>(val: unknown, fallback: T[] = []): T[] => {
  if (Array.isArray(val)) return val as T[];
  if (typeof val === "string") {
    try {
      const parsed = JSON.parse(val) as unknown;
      return Array.isArray(parsed) ? (parsed as T[]) : fallback;
    } catch {
      return fallback;
    }
  }
  return fallback;
};

const parseJsonObj = (val: unknown): Record<string, unknown> => {
  if (val && typeof val === "object" && !Array.isArray(val)) return val as Record<string, unknown>;
  if (typeof val === "string") {
    try {
      const parsed = JSON.parse(val) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return {};
    }
  }
  return {};
};

const normalizeCredential = (row: TAvCredentialRow): TAvCredentialRow => ({
  ...row,
  allowedHosts: parseJsonArray<string>(row.allowedHosts),
  allowedMethods: parseJsonArray<string>(row.allowedMethods, ["GET", "POST"]),
  allowedPathPatterns: parseJsonArray<string>(row.allowedPathPatterns, ["/*"]),
  serviceType: row.serviceType ?? "http",
  transport: row.transport ?? null,
  allowedTools: row.allowedTools ? parseJsonArray<string>(row.allowedTools) : null
});

const normalizeSession = (row: TAvSessionRow): TAvSessionRow => ({
  ...row,
  bundleIds: parseJsonArray<string>(row.bundleIds)
});

const normalizeBundle = (row: TAvAccessBundleRow): TAvAccessBundleRow => ({
  ...row,
  rules: parseJsonArray<TAvAccessBundleRule>(row.rules)
});

const normalizeSkill = (row: TAvSkillRow): TAvSkillRow => ({
  ...row,
  inputSchema: parseJsonObj(row.inputSchema)
});

const normalizeHook = (row: TAvHookRow): TAvHookRow => ({
  ...row,
  config: parseJsonObj(row.config)
});

export type TAgentVaultCeDALFactory = ReturnType<typeof agentVaultCeDALFactory>;

export const agentVaultCeDALFactory = (db: TDbClient) => {
  const listCredentials = async (projectId: string): Promise<TAvCredentialRow[]> => {
    try {
      const rows = await db.replicaNode()<TAvCredentialRow>("ce_av_credentials")
        .where({ projectId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeCredential);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListCredentials" });
    }
  };

  const findCredentialById = async (
    projectId: string,
    id: string
  ): Promise<TAvCredentialRow | null> => {
    try {
      const row = await db.replicaNode()<TAvCredentialRow>("ce_av_credentials")
        .where({ projectId, id })
        .first();
      return row ? normalizeCredential(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindCredentialById" });
    }
  };

  const findCredentialBySlug = async (
    projectId: string,
    slug: string
  ): Promise<TAvCredentialRow | null> => {
    try {
      const row = await db.replicaNode()<TAvCredentialRow>("ce_av_credentials")
        .where({ projectId, slug })
        .first();
      return row ? normalizeCredential(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindCredentialBySlug" });
    }
  };

  const createCredential = async (data: {
    projectId: string;
    orgId: string;
    name: string;
    slug: string;
    authType: TAvAuthType;
    encryptedPayload: Buffer;
    baseUrl?: string | null;
    allowedHosts: string[];
    allowedMethods: string[];
    allowedPathPatterns: string[];
    allowPrivateNetwork: boolean;
    serviceType?: TAvServiceType;
    transport?: TAvMcpTransport | null;
    allowedTools?: string[] | null;
  }): Promise<TAvCredentialRow> => {
    try {
      const [row] = await db<TAvCredentialRow>("ce_av_credentials")
        .insert({
          projectId: data.projectId,
          orgId: data.orgId,
          name: data.name,
          slug: data.slug,
          authType: data.authType,
          encryptedPayload: data.encryptedPayload,
          baseUrl: data.baseUrl ?? null,
          allowedHosts: JSON.stringify(data.allowedHosts) as unknown as string[],
          allowedMethods: JSON.stringify(data.allowedMethods) as unknown as string[],
          allowedPathPatterns: JSON.stringify(data.allowedPathPatterns) as unknown as string[],
          allowPrivateNetwork: data.allowPrivateNetwork,
          serviceType: data.serviceType ?? "http",
          transport: data.transport ?? null,
          allowedTools: (data.allowedTools ? JSON.stringify(data.allowedTools) : null) as unknown as string[] | null
        })
        .returning("*");
      return normalizeCredential(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateCredential" });
    }
  };

  const updateCredential = async (
    projectId: string,
    id: string,
    patch: Partial<{
      name: string;
      authType: TAvAuthType;
      encryptedPayload: Buffer;
      baseUrl: string | null;
      allowedHosts: string[];
      allowedMethods: string[];
      allowedPathPatterns: string[];
      allowPrivateNetwork: boolean;
      transport: TAvMcpTransport | null;
      allowedTools: string[] | null;
    }>
  ): Promise<TAvCredentialRow | null> => {
    try {
      const updateObj: Record<string, unknown> = {};
      if (patch.name !== undefined) updateObj.name = patch.name;
      if (patch.authType !== undefined) updateObj.authType = patch.authType;
      if (patch.encryptedPayload !== undefined) updateObj.encryptedPayload = patch.encryptedPayload;
      if (patch.baseUrl !== undefined) updateObj.baseUrl = patch.baseUrl;
      if (patch.allowedHosts !== undefined) updateObj.allowedHosts = JSON.stringify(patch.allowedHosts);
      if (patch.allowedMethods !== undefined) updateObj.allowedMethods = JSON.stringify(patch.allowedMethods);
      if (patch.allowedPathPatterns !== undefined)
        updateObj.allowedPathPatterns = JSON.stringify(patch.allowedPathPatterns);
      if (patch.allowPrivateNetwork !== undefined)
        updateObj.allowPrivateNetwork = patch.allowPrivateNetwork;
      if (patch.transport !== undefined) updateObj.transport = patch.transport;
      if (patch.allowedTools !== undefined)
        updateObj.allowedTools = patch.allowedTools ? JSON.stringify(patch.allowedTools) : null;

      const [row] = await db<TAvCredentialRow>("ce_av_credentials")
        .where({ projectId, id })
        .update(updateObj)
        .returning("*");
      return row ? normalizeCredential(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpdateCredential" });
    }
  };

  const deleteCredential = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_credentials").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteCredential" });
    }
  };

  const upsertPersonalValue = async (
    credentialId: string,
    userId: string,
    encryptedPayload: Buffer
  ) => {
    try {
      const existing = await db<{ id: string }>("ce_av_personal_values")
        .where("credentialId", credentialId)
        .andWhere("userId", userId)
        .first();
      if (existing) {
        await db("ce_av_personal_values")
          .where({ credentialId, userId })
          .update({ encryptedPayload });
        return;
      }
      await db("ce_av_personal_values").insert({ credentialId, userId, encryptedPayload });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpsertPersonalValue" });
    }
  };

  const findPersonalValue = async (
    credentialId: string,
    userId: string
  ): Promise<{ encryptedPayload: Buffer } | null> => {
    try {
      const row = await db.replicaNode()<{ encryptedPayload: Buffer }>("ce_av_personal_values")
        .where("credentialId", credentialId)
        .andWhere("userId", userId)
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindPersonalValue" });
    }
  };

  const deletePersonalValue = async (credentialId: string, userId: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_personal_values").where({ credentialId, userId }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeletePersonalValue" });
    }
  };

  // Sessions
  const listSessions = async (projectId: string): Promise<TAvSessionRow[]> => {
    try {
      const rows = await db.replicaNode()<TAvSessionRow>("ce_av_sessions")
        .where({ projectId })
        .orderBy("createdAt", "desc")
        .limit(200);
      return rows.map(normalizeSession);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListSessions" });
    }
  };

  const findSessionByTokenHash = async (tokenHash: string): Promise<TAvSessionRow | null> => {
    try {
      const row = await db.replicaNode()<TAvSessionRow>("ce_av_sessions")
        .where({ tokenHash })
        .first();
      return row ? normalizeSession(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindSessionByTokenHash" });
    }
  };

  const createSession = async (data: {
    projectId: string;
    orgId: string;
    name: string;
    actorType: string;
    actorId: string;
    tokenPrefix: string;
    tokenHash: string;
    bundleIds: string[];
    delegationId?: string | null;
    expiresAt: Date;
  }): Promise<TAvSessionRow> => {
    try {
      const [row] = await db<TAvSessionRow>("ce_av_sessions")
        .insert({
          projectId: data.projectId,
          orgId: data.orgId,
          name: data.name,
          actorType: data.actorType,
          actorId: data.actorId,
          tokenPrefix: data.tokenPrefix,
          tokenHash: data.tokenHash,
          bundleIds: JSON.stringify(data.bundleIds) as unknown as string[],
          delegationId: data.delegationId ?? null,
          expiresAt: data.expiresAt
        })
        .returning("*");
      return normalizeSession(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateSession" });
    }
  };

  const touchSessionLastUsed = async (id: string) => {
    try {
      await db("ce_av_sessions").where({ id }).update({ lastUsedAt: new Date() });
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvTouchSession" });
    }
  };

  const revokeSession = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_sessions")
        .where({ projectId, id })
        .update({ revokedAt: new Date() });
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvRevokeSession" });
    }
  };

  const purgeExpiredSessionsAndDelegations = async (cutoff: Date) => {
    try {
      const sessionsRemoved = await db("ce_av_sessions")
        .where("expiresAt", "<", cutoff)
        .del();
      const delegationsRemoved = await db("ce_av_delegations")
        .where("expiresAt", "<", cutoff)
        .del();
      return { sessionsRemoved, delegationsRemoved };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvPurgeExpired" });
    }
  };

  // Access Bundles
  const listAccessBundles = async (projectId: string): Promise<TAvAccessBundleRow[]> => {
    try {
      const rows = await db.replicaNode()<TAvAccessBundleRow>("ce_av_access_bundles")
        .where({ projectId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeBundle);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListAccessBundles" });
    }
  };

  const findAccessBundlesByIds = async (
    projectId: string,
    ids: string[]
  ): Promise<TAvAccessBundleRow[]> => {
    if (ids.length === 0) return [];
    try {
      const rows = await db.replicaNode()<TAvAccessBundleRow>("ce_av_access_bundles")
        .where({ projectId })
        .whereIn("id", ids);
      return rows.map(normalizeBundle);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindAccessBundlesByIds" });
    }
  };

  const createAccessBundle = async (data: {
    projectId: string;
    name: string;
    description?: string | null;
    rules: TAvAccessBundleRule[];
  }): Promise<TAvAccessBundleRow> => {
    try {
      const [row] = await db<TAvAccessBundleRow>("ce_av_access_bundles")
        .insert({
          projectId: data.projectId,
          name: data.name,
          description: data.description ?? null,
          rules: JSON.stringify(data.rules) as unknown as TAvAccessBundleRule[]
        })
        .returning("*");
      return normalizeBundle(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateAccessBundle" });
    }
  };

  const updateAccessBundle = async (
    projectId: string,
    id: string,
    patch: Partial<{ name: string; description: string | null; rules: TAvAccessBundleRule[] }>
  ): Promise<TAvAccessBundleRow | null> => {
    try {
      const upd: Record<string, unknown> = {};
      if (patch.name !== undefined) upd.name = patch.name;
      if (patch.description !== undefined) upd.description = patch.description;
      if (patch.rules !== undefined) upd.rules = JSON.stringify(patch.rules);
      const [row] = await db<TAvAccessBundleRow>("ce_av_access_bundles")
        .where({ projectId, id })
        .update(upd)
        .returning("*");
      return row ? normalizeBundle(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpdateAccessBundle" });
    }
  };

  const deleteAccessBundle = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_access_bundles").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteAccessBundle" });
    }
  };

  // Delegations
  const listDelegations = async (projectId: string): Promise<TAvDelegationRow[]> => {
    try {
      return await db.replicaNode()<TAvDelegationRow>("ce_av_delegations")
        .where({ projectId })
        .orderBy("createdAt", "desc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListDelegations" });
    }
  };

  const findDelegationById = async (
    projectId: string,
    id: string
  ): Promise<TAvDelegationRow | null> => {
    try {
      const row = await db.replicaNode()<TAvDelegationRow>("ce_av_delegations")
        .where({ projectId, id })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindDelegationById" });
    }
  };

  const createDelegation = async (data: {
    projectId: string;
    delegatorUserId: string;
    delegateeName: string;
    bundleId?: string | null;
    maxCalls?: number | null;
    expiresAt: Date;
  }): Promise<TAvDelegationRow> => {
    try {
      const [row] = await db<TAvDelegationRow>("ce_av_delegations")
        .insert({
          projectId: data.projectId,
          delegatorUserId: data.delegatorUserId,
          delegateeName: data.delegateeName,
          bundleId: data.bundleId ?? null,
          maxCalls: data.maxCalls ?? null,
          usedCalls: 0,
          expiresAt: data.expiresAt
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateDelegation" });
    }
  };

  const incrementDelegationCalls = async (id: string, tx?: Knex): Promise<TAvDelegationRow | null> => {
    try {
      const client = tx ?? db;
      const [row] = await client<TAvDelegationRow>("ce_av_delegations")
        .where({ id })
        .increment("usedCalls", 1)
        .returning("*");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvIncrementDelegationCalls" });
    }
  };

  const revokeDelegation = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_delegations")
        .where({ projectId, id })
        .update({ revokedAt: new Date() });
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvRevokeDelegation" });
    }
  };

  // OAuth Connections & Tokens
  const listOAuthConnections = async (projectId: string): Promise<TAvOAuthConnectionRow[]> => {
    try {
      return await db.replicaNode()<TAvOAuthConnectionRow>("ce_av_oauth_connections")
        .where({ projectId })
        .orderBy("createdAt", "desc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListOAuthConnections" });
    }
  };

  const findOAuthConnectionById = async (id: string): Promise<TAvOAuthConnectionRow | null> => {
    try {
      const row = await db.replicaNode()<TAvOAuthConnectionRow>("ce_av_oauth_connections")
        .where({ id })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindOAuthConnectionById" });
    }
  };

  const createOAuthConnection = async (data: {
    projectId: string;
    orgId: string;
    name: string;
    provider: string;
    clientId: string;
    encryptedClientSecret: Buffer;
    authorizeUrl: string;
    tokenUrl: string;
    scopes: string;
    credentialId?: string | null;
  }): Promise<TAvOAuthConnectionRow> => {
    try {
      const [row] = await db<TAvOAuthConnectionRow>("ce_av_oauth_connections")
        .insert({
          ...data,
          credentialId: data.credentialId ?? null
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateOAuthConnection" });
    }
  };

  const deleteOAuthConnection = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_oauth_connections").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteOAuthConnection" });
    }
  };

  const upsertOAuthUserToken = async (data: {
    connectionId: string;
    userId: string;
    encryptedTokens: Buffer;
    expiresAt: Date | null;
  }) => {
    try {
      const existing = await db<{ id: string }>("ce_av_oauth_user_tokens")
        .where("connectionId", data.connectionId)
        .andWhere("userId", data.userId)
        .first();
      if (existing) {
        await db("ce_av_oauth_user_tokens")
          .where({ connectionId: data.connectionId, userId: data.userId })
          .update({ encryptedTokens: data.encryptedTokens, expiresAt: data.expiresAt });
        return;
      }
      await db("ce_av_oauth_user_tokens").insert(data);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpsertOAuthUserToken" });
    }
  };

  const findOAuthUserToken = async (
    connectionId: string,
    userId: string
  ): Promise<TAvOAuthUserTokenRow | null> => {
    try {
      const row = await db.replicaNode()<TAvOAuthUserTokenRow>("ce_av_oauth_user_tokens")
        .where({ connectionId, userId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindOAuthUserToken" });
    }
  };

  const listExpiringOAuthTokens = async (beforeDate: Date): Promise<TAvOAuthUserTokenRow[]> => {
    try {
      return await db.replicaNode()<TAvOAuthUserTokenRow>("ce_av_oauth_user_tokens")
        .whereNotNull("expiresAt")
        .andWhere("expiresAt", "<=", beforeDate)
        .limit(100);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListExpiringOAuthTokens" });
    }
  };

  // Variables & Proxy CAs
  const listVariables = async (projectId: string): Promise<TAvVariableRow[]> => {
    try {
      return await db.replicaNode()<TAvVariableRow>("ce_av_variables")
        .where({ projectId })
        .orderBy("key", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListVariables" });
    }
  };

  const listProjectAgentVaultVariables = async (
    projectId: string
  ): Promise<Array<{ id: string; projectId: string; key: string; type: string }>> => {
    try {
      const hasTable = await db.schema.hasTable("agent_vault_variables");
      if (!hasTable) return [];
      return await db
        .replicaNode()("agent_vault_variables")
        .where({ projectId })
        .select("id", "projectId", "key", "type")
        .orderBy("key", "asc");
    } catch {
      return [];
    }
  };

  const listProjectAgentVaultSkills = async (
    projectId: string
  ): Promise<Array<{ id: string; projectId: string; name: string; description: string }>> => {
    try {
      const hasTable = await db.schema.hasTable("agent_vault_skills");
      if (!hasTable) return [];
      return await db
        .replicaNode()("agent_vault_skills")
        .where({ projectId })
        .whereNull("sessionId")
        .select("id", "projectId", "name", "description")
        .orderBy("name", "asc");
    } catch {
      return [];
    }
  };

  const findProjectAgentVaultSkillByName = async (
    projectId: string,
    name: string
  ): Promise<{
    id: string;
    name: string;
    description: string;
    latestVersion?: { version: number; fileCount: number; encryptedFiles: Buffer | null } | null;
  } | null> => {
    try {
      const hasTable = await db.schema.hasTable("agent_vault_skills");
      if (!hasTable) return null;
      const skill = await db
        .replicaNode()("agent_vault_skills")
        .where({ projectId, name })
        .whereNull("sessionId")
        .select("id", "name", "description")
        .first();
      if (!skill) return null;
      const latestVersion = await db
        .replicaNode()("agent_vault_skill_versions")
        .where({ skillId: skill.id })
        .orderBy("version", "desc")
        .select("version", "fileCount", "encryptedFiles")
        .first();
      return { ...skill, latestVersion: latestVersion ?? null };
    } catch {
      return null;
    }
  };

  const listProjectAgentVaultServices = async (
    projectId: string
  ): Promise<
    Array<{
      id: string;
      name: string | null;
      type: string;
      hostPattern: string | null;
      credentialType: string;
      description: string | null;
    }>
  > => {
    try {
      const hasTable = await db.schema.hasTable("agent_vault_services");
      if (!hasTable) return [];
      return await db
        .replicaNode()("agent_vault_services")
        .where({ projectId })
        .whereNull("sessionId")
        .select("id", "name", "type", "hostPattern", "credentialType", "description")
        .orderBy("name", "asc");
    } catch {
      return [];
    }
  };

  const upsertVariable = async (data: {
    projectId: string;
    key: string;
    value: string;
    description?: string | null;
  }): Promise<TAvVariableRow> => {
    try {
      const existing = await db<TAvVariableRow>("ce_av_variables")
        .where({ projectId: data.projectId, key: data.key })
        .first();
      if (existing) {
        const [updated] = await db<TAvVariableRow>("ce_av_variables")
          .where({ id: existing.id })
          .update({ value: data.value, description: data.description ?? existing.description })
          .returning("*");
        return updated;
      }
      const [created] = await db<TAvVariableRow>("ce_av_variables")
        .insert({
          projectId: data.projectId,
          key: data.key,
          value: data.value,
          description: data.description ?? null
        })
        .returning("*");
      return created;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpsertVariable" });
    }
  };

  const deleteVariable = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_variables").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteVariable" });
    }
  };

  const findLatestProxyCa = async (projectId: string): Promise<TAvProxyCaRow | null> => {
    try {
      const row = await db.replicaNode()<TAvProxyCaRow>("ce_av_proxy_cas")
        .where({ projectId })
        .orderBy("createdAt", "desc")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindLatestProxyCa" });
    }
  };

  const createProxyCa = async (data: {
    projectId: string;
    orgId: string;
    commonName: string;
    certificatePem: string;
    encryptedPrivateKey: Buffer;
    expiresAt: Date;
  }): Promise<TAvProxyCaRow> => {
    try {
      const [row] = await db<TAvProxyCaRow>("ce_av_proxy_cas").insert(data).returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateProxyCa" });
    }
  };

  // Skills & Hooks & Logs
  const listSkills = async (projectId: string): Promise<TAvSkillRow[]> => {
    try {
      const rows = await db.replicaNode()<TAvSkillRow>("ce_av_skills")
        .where({ projectId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeSkill);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListSkills" });
    }
  };

  const createSkill = async (data: {
    projectId: string;
    name: string;
    credentialId?: string | null;
    method: string;
    pathTemplate: string;
    inputSchema: Record<string, unknown>;
    riskLevel: "low" | "medium" | "high";
    requireApproval: boolean;
  }): Promise<TAvSkillRow> => {
    try {
      const [row] = await db<TAvSkillRow>("ce_av_skills")
        .insert({
          projectId: data.projectId,
          name: data.name,
          credentialId: data.credentialId ?? null,
          method: data.method,
          pathTemplate: data.pathTemplate,
          inputSchema: JSON.stringify(data.inputSchema) as unknown as Record<string, unknown>,
          riskLevel: data.riskLevel,
          requireApproval: data.requireApproval
        })
        .returning("*");
      return normalizeSkill(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateSkill" });
    }
  };

  const deleteSkill = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_skills").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteSkill" });
    }
  };

  const listHooks = async (projectId: string): Promise<TAvHookRow[]> => {
    try {
      const rows = await db.replicaNode()<TAvHookRow>("ce_av_hooks")
        .where({ projectId })
        .orderBy("priority", "asc");
      return rows.map(normalizeHook);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListHooks" });
    }
  };

  const createHook = async (data: {
    projectId: string;
    name: string;
    stage: TAvHookStage;
    hookType: TAvHookType;
    config: Record<string, unknown>;
    isActive: boolean;
    priority: number;
  }): Promise<TAvHookRow> => {
    try {
      const [row] = await db<TAvHookRow>("ce_av_hooks")
        .insert({
          projectId: data.projectId,
          name: data.name,
          stage: data.stage,
          hookType: data.hookType,
          config: JSON.stringify(data.config) as unknown as Record<string, unknown>,
          isActive: data.isActive,
          priority: data.priority
        })
        .returning("*");
      return normalizeHook(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateHook" });
    }
  };

  const deleteHook = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_hooks").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteHook" });
    }
  };

  const updateSkill = async (
    projectId: string,
    id: string,
    data: Partial<{
      name: string;
      credentialId: string | null;
      method: string;
      pathTemplate: string;
      inputSchema: Record<string, unknown>;
      riskLevel: "low" | "medium" | "high";
      requireApproval: boolean;
    }>
  ): Promise<TAvSkillRow | null> => {
    try {
      const patch: Record<string, unknown> = {};
      if (data.name !== undefined) patch.name = data.name;
      if (data.credentialId !== undefined) patch.credentialId = data.credentialId;
      if (data.method !== undefined) patch.method = data.method;
      if (data.pathTemplate !== undefined) patch.pathTemplate = data.pathTemplate;
      if (data.inputSchema !== undefined) patch.inputSchema = JSON.stringify(data.inputSchema);
      if (data.riskLevel !== undefined) patch.riskLevel = data.riskLevel;
      if (data.requireApproval !== undefined) patch.requireApproval = data.requireApproval;
      const [row] = await db<TAvSkillRow>("ce_av_skills")
        .where({ projectId, id })
        .update(patch)
        .returning("*");
      return row ? normalizeSkill(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpdateSkill" });
    }
  };

  const updateHook = async (
    projectId: string,
    id: string,
    data: Partial<{
      name: string;
      stage: TAvHookStage;
      hookType: TAvHookType;
      config: Record<string, unknown>;
      isActive: boolean;
      priority: number;
    }>
  ): Promise<TAvHookRow | null> => {
    try {
      const patch: Record<string, unknown> = {};
      if (data.name !== undefined) patch.name = data.name;
      if (data.stage !== undefined) patch.stage = data.stage;
      if (data.hookType !== undefined) patch.hookType = data.hookType;
      if (data.config !== undefined) patch.config = JSON.stringify(data.config);
      if (data.isActive !== undefined) patch.isActive = data.isActive;
      if (data.priority !== undefined) patch.priority = data.priority;
      const [row] = await db<TAvHookRow>("ce_av_hooks")
        .where({ projectId, id })
        .update(patch)
        .returning("*");
      return row ? normalizeHook(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpdateHook" });
    }
  };

  const sumUsageSince = async (
    projectId: string,
    since: Date
  ): Promise<{ totalTokens: number; totalCostMicroUsd: number }> => {
    try {
      const row = (await db.replicaNode()("ce_av_usage_records")
        .where({ projectId })
        .andWhere("createdAt", ">=", since)
        .sum({
          totalTokens: "totalTokens",
          totalCostMicroUsd: "estimatedCostMicroUsd"
        })
        .first()) as { totalTokens?: string | number | null; totalCostMicroUsd?: string | number | null } | undefined;
      return {
        totalTokens: Number.parseInt(String(row?.totalTokens ?? "0"), 10) || 0,
        totalCostMicroUsd: Number.parseInt(String(row?.totalCostMicroUsd ?? "0"), 10) || 0
      };
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvSumUsageSince" });
    }
  };

  const createSessionLog = async (data: {
    sessionId: string;
    projectId: string;
    orgId: string;
    credentialId?: string | null;
    method: string;
    targetUrl: string;
    statusCode?: number | null;
    latencyMs: number;
    decision: "allowed" | "blocked" | "redacted" | "rate_limited" | "pending_approval";
    hookNotes?: string | null;
    serviceType?: TAvServiceType | null;
    mcp?: Array<{ tool: string | null }> | null;
  }): Promise<TAvSessionLogRow> => {
    try {
      const [row] = await db<TAvSessionLogRow>("ce_av_session_logs")
        .insert({
          sessionId: data.sessionId,
          projectId: data.projectId,
          orgId: data.orgId,
          credentialId: data.credentialId ?? null,
          method: data.method,
          targetUrl: data.targetUrl,
          statusCode: data.statusCode ?? null,
          latencyMs: data.latencyMs,
          decision: data.decision,
          hookNotes: data.hookNotes ?? null,
          ...parseLogTarget(data.targetUrl),
          serviceType: data.serviceType ?? null,
          mcp: (data.mcp ? JSON.stringify(data.mcp) : null) as unknown as Array<{ tool: string | null }> | null
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateSessionLog" });
    }
  };

  const listSessionLogs = async (projectId: string, limit = 200): Promise<TAvSessionLogRow[]> => {
    try {
      return await db.replicaNode()<TAvSessionLogRow>("ce_av_session_logs")
        .where({ projectId })
        .orderBy("createdAt", "desc")
        .limit(limit);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListSessionLogs" });
    }
  };

  const listSessionLogsPage = async (
    projectId: string,
    { limit, after }: { limit: number; after?: { createdAt: Date; id: string } }
  ): Promise<TAvSessionLogRow[]> => {
    try {
      const query = db
        .replicaNode()<TAvSessionLogRow>("ce_av_session_logs")
        .where({ projectId })
        .orderBy([
          { column: "createdAt", order: "desc" },
          { column: "id", order: "desc" }
        ])
        .limit(limit + 1);
      if (after) {
        void query.whereRaw('("createdAt", "id") < (?, ?)', [after.createdAt, after.id]);
      }
      return await query;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListSessionLogsPage" });
    }
  };

  // Quotas & Usage
  const listQuotas = async (projectId: string): Promise<TAvQuotaRow[]> => {
    try {
      return await db.replicaNode()<TAvQuotaRow>("ce_av_quotas")
        .where({ projectId })
        .orderBy("createdAt", "desc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListQuotas" });
    }
  };

  const upsertQuota = async (data: {
    projectId: string;
    scopeType: "project" | "session" | "bundle";
    scopeId: string;
    rpmLimit?: number | null;
    dailyRequestLimit?: number | null;
    monthlyTokenLimit?: number | null;
    monthlyCostCentsLimit?: number | null;
  }): Promise<TAvQuotaRow> => {
    try {
      const existing = await db<TAvQuotaRow>("ce_av_quotas")
        .where({ projectId: data.projectId, scopeType: data.scopeType, scopeId: data.scopeId })
        .first();
      if (existing) {
        const [updated] = await db<TAvQuotaRow>("ce_av_quotas")
          .where({ id: existing.id })
          .update({
            rpmLimit: data.rpmLimit ?? null,
            dailyRequestLimit: data.dailyRequestLimit ?? null,
            monthlyTokenLimit: data.monthlyTokenLimit ?? null,
            monthlyCostCentsLimit: data.monthlyCostCentsLimit ?? null
          })
          .returning("*");
        return updated;
      }
      const [created] = await db<TAvQuotaRow>("ce_av_quotas")
        .insert({
          projectId: data.projectId,
          scopeType: data.scopeType,
          scopeId: data.scopeId,
          rpmLimit: data.rpmLimit ?? null,
          dailyRequestLimit: data.dailyRequestLimit ?? null,
          monthlyTokenLimit: data.monthlyTokenLimit ?? null,
          monthlyCostCentsLimit: data.monthlyCostCentsLimit ?? null
        })
        .returning("*");
      return created;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvUpsertQuota" });
    }
  };

  const deleteQuota = async (projectId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_av_quotas").where({ projectId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvDeleteQuota" });
    }
  };

  const createUsageRecord = async (data: {
    projectId: string;
    orgId: string;
    sessionId?: string | null;
    credentialId?: string | null;
    provider: string;
    model?: string | null;
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    estimatedCostMicroUsd: number;
  }): Promise<TAvUsageRecordRow> => {
    try {
      const [row] = await db<TAvUsageRecordRow>("ce_av_usage_records")
        .insert({
          projectId: data.projectId,
          orgId: data.orgId,
          sessionId: data.sessionId ?? null,
          credentialId: data.credentialId ?? null,
          provider: data.provider,
          model: data.model ?? null,
          promptTokens: data.promptTokens,
          completionTokens: data.completionTokens,
          totalTokens: data.totalTokens,
          estimatedCostMicroUsd: data.estimatedCostMicroUsd
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCreateUsageRecord" });
    }
  };

  const listUsageRecordsSince = async (
    projectId: string,
    since: Date
  ): Promise<TAvUsageRecordRow[]> => {
    try {
      return await db.replicaNode()<TAvUsageRecordRow>("ce_av_usage_records")
        .where({ projectId })
        .andWhere("createdAt", ">=", since)
        .orderBy("createdAt", "desc")
        .limit(5000);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvListUsageRecordsSince" });
    }
  };

  const countRequestsSince = async (projectId: string, since: Date): Promise<number> => {
    try {
      const res = await db.replicaNode()("ce_av_usage_records")
        .where({ projectId })
        .andWhere("createdAt", ">=", since)
        .count<{ count: string }>("id as count")
        .first();
      return Number.parseInt(res?.count ?? "0", 10);
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvCountRequestsSince" });
    }
  };

  const findOAuthConnectionByCredentialId = async (
    projectId: string,
    credentialId: string
  ): Promise<TAvOAuthConnectionRow | null> => {
    try {
      const row = await db.replicaNode()<TAvOAuthConnectionRow>("ce_av_oauth_connections")
        .where({ projectId, credentialId })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindOAuthConnectionByCredentialId" });
    }
  };

  const findSkillByName = async (projectId: string, name: string): Promise<TAvSkillRow | null> => {
    try {
      const row = await db.replicaNode()<TAvSkillRow>("ce_av_skills")
        .where({ projectId, name })
        .first();
      return row ? normalizeSkill(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CeAvFindSkillByName" });
    }
  };

  const getSessionLogStorage = async (projectId: string) => {
    const row = await db.replicaNode()("ce_av_session_log_storage").where({ projectId }).first();
    return row ?? null;
  };

  const upsertSessionLogStorage = async (data: {
    projectId: string;
    orgId: string;
    storageBackend: "db" | "s3";
    s3Bucket?: string | null;
    s3Region?: string | null;
    s3Endpoint?: string | null;
    s3Prefix?: string;
    s3ForcePathStyle?: boolean;
    encryptedS3Credentials?: Buffer | null;
    alertWebhookUrl?: string | null;
  }) => {
    const existing = await db("ce_av_session_log_storage").where({ projectId: data.projectId }).first();
    if (existing) {
      const [updated] = await db("ce_av_session_log_storage")
        .where({ projectId: data.projectId })
        .update({
          storageBackend: data.storageBackend,
          s3Bucket: data.s3Bucket ?? null,
          s3Region: data.s3Region ?? null,
          s3Endpoint: data.s3Endpoint ?? null,
          s3Prefix: data.s3Prefix ?? "agent-vault-logs/",
          s3ForcePathStyle: Boolean(data.s3ForcePathStyle),
          ...(data.encryptedS3Credentials !== undefined
            ? { encryptedS3Credentials: data.encryptedS3Credentials }
            : {}),
          alertWebhookUrl: data.alertWebhookUrl ?? null,
          updated_at: new Date()
        })
        .returning("*");
      return updated;
    }
    const [inserted] = await db("ce_av_session_log_storage")
      .insert({
        projectId: data.projectId,
        orgId: data.orgId,
        storageBackend: data.storageBackend,
        s3Bucket: data.s3Bucket ?? null,
        s3Region: data.s3Region ?? null,
        s3Endpoint: data.s3Endpoint ?? null,
        s3Prefix: data.s3Prefix ?? "agent-vault-logs/",
        s3ForcePathStyle: Boolean(data.s3ForcePathStyle),
        encryptedS3Credentials: data.encryptedS3Credentials ?? null,
        alertWebhookUrl: data.alertWebhookUrl ?? null
      })
      .returning("*");
    return inserted;
  };

  const pruneOldSessionLogs = async (retentionDays = 30): Promise<number> => {
    const cutoff = new Date(Date.now() - retentionDays * 86_400_000);
    return db("ce_av_session_logs").where("createdAt", "<", cutoff).del().catch(() => 0);
  };

  return {
    listCredentials,
    findCredentialById,
    findCredentialBySlug,
    createCredential,
    updateCredential,
    deleteCredential,
    upsertPersonalValue,
    findPersonalValue,
    deletePersonalValue,
    listSessions,
    findSessionByTokenHash,
    createSession,
    touchSessionLastUsed,
    revokeSession,
    purgeExpiredSessionsAndDelegations,
    listAccessBundles,
    findAccessBundlesByIds,
    createAccessBundle,
    updateAccessBundle,
    deleteAccessBundle,
    listDelegations,
    findDelegationById,
    createDelegation,
    incrementDelegationCalls,
    revokeDelegation,
    listOAuthConnections,
    findOAuthConnectionById,
    findOAuthConnectionByCredentialId,
    createOAuthConnection,
    deleteOAuthConnection,
    upsertOAuthUserToken,
    findOAuthUserToken,
    listExpiringOAuthTokens,
    listVariables,
    listProjectAgentVaultVariables,
    listProjectAgentVaultSkills,
    findProjectAgentVaultSkillByName,
    listProjectAgentVaultServices,
    upsertVariable,
    deleteVariable,
    findLatestProxyCa,
    createProxyCa,
    listSkills,
    findSkillByName,
    createSkill,
    updateSkill,
    deleteSkill,
    listHooks,
    createHook,
    updateHook,
    deleteHook,
    createSessionLog,
    listSessionLogs,
    listSessionLogsPage,
    listQuotas,
    upsertQuota,
    deleteQuota,
    createUsageRecord,
    listUsageRecordsSince,
    sumUsageSince,
    countRequestsSince,
    getSessionLogStorage,
    upsertSessionLogStorage,
    pruneOldSessionLogs
  };
};
