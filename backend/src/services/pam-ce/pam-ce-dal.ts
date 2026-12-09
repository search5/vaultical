import { Knex } from "knex";

import { TDbClient } from "@app/db";
import { DatabaseError } from "@app/lib/errors";

import {
  TPamAccessRequestRow,
  TPamAccessRequestStatus,
  TPamAccountPolicyConfig,
  TPamAccountRow,
  TPamAuthType,
  TPamDevicePosturePolicyRow,
  TPamDevicePostureRules,
  TPamDiscoveredAssetRow,
  TPamDiscoverySourceRow,
  TPamFolderRow,
  TPamHealthStatus,
  TPamRecordingFormat,
  TPamRecordingStorageBackend,
  TPamResourceRow,
  TPamResourceType,
  TPamSessionActivityRow,
  TPamSessionRecordingRow,
  TPamSessionRow,
  TPamSessionStatus,
  TPamTemplateRow
} from "./pam-ce-types";

const parseJsonObj = <T extends Record<string, unknown>>(val: unknown): T => {
  if (val && typeof val === "object" && !Array.isArray(val)) return val as T;
  if (typeof val === "string") {
    try {
      const parsed: unknown = JSON.parse(val);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as T;
    } catch {
      return {} as T;
    }
  }
  return {} as T;
};

const normalizeResource = (row: TPamResourceRow): TPamResourceRow => ({
  ...row,
  connectionConfig: parseJsonObj(row.connectionConfig)
});

const normalizeAccount = (row: TPamAccountRow): TPamAccountRow => ({
  ...row,
  policyConfig: parseJsonObj<TPamAccountPolicyConfig>(row.policyConfig)
});

const normalizeTemplate = (row: TPamTemplateRow): TPamTemplateRow => ({
  ...row,
  defaults: parseJsonObj(row.defaults)
});

const normalizeDiscoverySource = (row: TPamDiscoverySourceRow): TPamDiscoverySourceRow => ({
  ...row,
  config: parseJsonObj(row.config)
});

const normalizeDiscoveredAsset = (row: TPamDiscoveredAssetRow): TPamDiscoveredAssetRow => ({
  ...row,
  metadata: parseJsonObj(row.metadata)
});

const normalizePosturePolicy = (row: TPamDevicePosturePolicyRow): TPamDevicePosturePolicyRow => ({
  ...row,
  rules: parseJsonObj<TPamDevicePostureRules>(row.rules)
});

export type TPamCeDALFactory = ReturnType<typeof pamCeDALFactory>;

export const pamCeDALFactory = (db: TDbClient) => {
  // Folders
  const listFolders = async (orgId: string): Promise<TPamFolderRow[]> => {
    try {
      return await db.replicaNode()<TPamFolderRow>("ce_pam_folders")
        .where({ orgId })
        .orderBy("createdAt", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListFolders" });
    }
  };

  const createFolder = async (data: {
    orgId: string;
    parentId?: string | null;
    name: string;
    description?: string | null;
  }): Promise<TPamFolderRow> => {
    try {
      const [row] = await db<TPamFolderRow>("ce_pam_folders")
        .insert({
          orgId: data.orgId,
          parentId: data.parentId ?? null,
          name: data.name,
          description: data.description ?? null
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateFolder" });
    }
  };

  const updateFolder = async (
    orgId: string,
    id: string,
    data: { name?: string; description?: string | null; parentId?: string | null }
  ): Promise<TPamFolderRow | null> => {
    try {
      const [row] = await db<TPamFolderRow>("ce_pam_folders")
        .where({ orgId, id })
        .update({ ...data, updatedAt: new Date() })
        .returning("*");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateFolder" });
    }
  };

  const deleteFolder = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_folders").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteFolder" });
    }
  };

  // Resources
  const listResources = async (orgId: string): Promise<TPamResourceRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamResourceRow>("ce_pam_resources")
        .where({ orgId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeResource);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListResources" });
    }
  };

  const findResourceById = async (orgId: string, id: string, tx?: Knex): Promise<TPamResourceRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TPamResourceRow>("ce_pam_resources")
        .where({ orgId, id })
        .first();
      return row ? normalizeResource(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindResourceById" });
    }
  };

  const createResource = async (data: {
    orgId: string;
    folderId?: string | null;
    name: string;
    resourceType: TPamResourceType;
    host: string;
    port: number;
    connectionConfig?: Record<string, unknown>;
    caCert?: string | null;
    tlsRejectUnauthorized?: boolean;
  }): Promise<TPamResourceRow> => {
    try {
      const [row] = await db<TPamResourceRow>("ce_pam_resources")
        .insert({
          orgId: data.orgId,
          folderId: data.folderId ?? null,
          name: data.name,
          resourceType: data.resourceType,
          host: data.host,
          port: data.port,
          connectionConfig: JSON.stringify(data.connectionConfig ?? {}) as unknown as Record<string, unknown>,
          caCert: data.caCert ?? null,
          tlsRejectUnauthorized: data.tlsRejectUnauthorized ?? true
        })
        .returning("*");
      return normalizeResource(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateResource" });
    }
  };

  const updateResource = async (
    orgId: string,
    id: string,
    data: Partial<{
      folderId: string | null;
      name: string;
      host: string;
      port: number;
      connectionConfig: Record<string, unknown>;
      caCert: string | null;
      tlsRejectUnauthorized: boolean;
      healthStatus: TPamHealthStatus;
      healthMessage: string | null;
      lastCheckedAt: Date | null;
    }>
  ): Promise<TPamResourceRow | null> => {
    try {
      const payload: Record<string, unknown> = { ...data, updatedAt: new Date() };
      if (data.connectionConfig !== undefined) {
        payload.connectionConfig = JSON.stringify(data.connectionConfig);
      }
      const [row] = await db<TPamResourceRow>("ce_pam_resources")
        .where({ orgId, id })
        .update(payload)
        .returning("*");
      return row ? normalizeResource(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateResource" });
    }
  };

  const deleteResource = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_resources").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteResource" });
    }
  };

  // Accounts
  const listAccounts = async (orgId: string, resourceId?: string): Promise<TPamAccountRow[]> => {
    try {
      let query = db.replicaNode()<TPamAccountRow>("ce_pam_accounts").where({ orgId });
      if (resourceId) query = query.andWhere({ resourceId });
      const rows = await query.orderBy("createdAt", "desc");
      return rows.map(normalizeAccount);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListAccounts" });
    }
  };

  const findAccountById = async (orgId: string, id: string, tx?: Knex): Promise<TPamAccountRow | null> => {
    try {
      const row = await (tx || db.replicaNode())<TPamAccountRow>("ce_pam_accounts")
        .where({ orgId, id })
        .first();
      return row ? normalizeAccount(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindAccountById" });
    }
  };

  const createAccount = async (data: {
    orgId: string;
    resourceId: string;
    name: string;
    username: string;
    authType: TPamAuthType;
    encryptedCredentials: Buffer;
    rotationEnabled: boolean;
    rotationIntervalDays: number | null;
    nextRotationAt: Date | null;
    requireApproval: boolean;
    maxSessionTtlMinutes: number;
    policyConfig: TPamAccountPolicyConfig;
  }): Promise<TPamAccountRow> => {
    try {
      const [row] = await db<TPamAccountRow>("ce_pam_accounts")
        .insert({
          ...data,
          policyConfig: JSON.stringify(data.policyConfig) as unknown as TPamAccountPolicyConfig
        })
        .returning("*");
      return normalizeAccount(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateAccount" });
    }
  };

  const updateAccount = async (
    orgId: string,
    id: string,
    data: Partial<{
      name: string;
      username: string;
      authType: TPamAuthType;
      encryptedCredentials: Buffer;
      rotationEnabled: boolean;
      rotationIntervalDays: number | null;
      lastRotatedAt: Date | null;
      nextRotationAt: Date | null;
      requireApproval: boolean;
      maxSessionTtlMinutes: number;
      policyConfig: TPamAccountPolicyConfig;
    }>
  ): Promise<TPamAccountRow | null> => {
    try {
      const payload: Record<string, unknown> = { ...data, updatedAt: new Date() };
      if (data.policyConfig !== undefined) {
        payload.policyConfig = JSON.stringify(data.policyConfig);
      }
      const [row] = await db<TPamAccountRow>("ce_pam_accounts")
        .where({ orgId, id })
        .update(payload)
        .returning("*");
      return row ? normalizeAccount(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateAccount" });
    }
  };

  const deleteAccount = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_accounts").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteAccount" });
    }
  };

  // Templates
  const listTemplates = async (orgId: string): Promise<TPamTemplateRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamTemplateRow>("ce_pam_account_templates")
        .where({ orgId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeTemplate);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListTemplates" });
    }
  };

  const createTemplate = async (data: {
    orgId: string;
    name: string;
    resourceType: TPamResourceType;
    defaults: Record<string, unknown>;
  }): Promise<TPamTemplateRow> => {
    try {
      const [row] = await db<TPamTemplateRow>("ce_pam_account_templates")
        .insert({
          orgId: data.orgId,
          name: data.name,
          resourceType: data.resourceType,
          defaults: JSON.stringify(data.defaults) as unknown as Record<string, unknown>
        })
        .returning("*");
      return normalizeTemplate(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateTemplate" });
    }
  };

  const updateTemplate = async (
    orgId: string,
    id: string,
    data: { name?: string; defaults?: Record<string, unknown> }
  ): Promise<TPamTemplateRow | null> => {
    try {
      const payload: Record<string, unknown> = { updatedAt: new Date() };
      if (data.name !== undefined) payload.name = data.name;
      if (data.defaults !== undefined) payload.defaults = JSON.stringify(data.defaults);
      const [row] = await db<TPamTemplateRow>("ce_pam_account_templates")
        .where({ orgId, id })
        .update(payload)
        .returning("*");
      return row ? normalizeTemplate(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateTemplate" });
    }
  };

  const deleteTemplate = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_account_templates").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteTemplate" });
    }
  };

  // Access Requests (JIT)
  const listAccessRequests = async (orgId: string): Promise<TPamAccessRequestRow[]> => {
    try {
      return await db.replicaNode()<TPamAccessRequestRow>("ce_pam_access_requests")
        .where({ orgId })
        .orderBy("createdAt", "desc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListAccessRequests" });
    }
  };

  const findAccessRequestById = async (orgId: string, id: string): Promise<TPamAccessRequestRow | null> => {
    try {
      const row = await db.replicaNode()<TPamAccessRequestRow>("ce_pam_access_requests")
        .where({ orgId, id })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindAccessRequestById" });
    }
  };

  const findActiveApprovedGrant = async (
    orgId: string,
    accountId: string,
    requesterUserId: string
  ): Promise<TPamAccessRequestRow | null> => {
    try {
      const row = await db.replicaNode()<TPamAccessRequestRow>("ce_pam_access_requests")
        .where({ orgId, accountId, requesterUserId, status: "approved" })
        .andWhere("expiresAt", ">", new Date())
        .orderBy("expiresAt", "desc")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindActiveApprovedGrant" });
    }
  };

  const createAccessRequest = async (data: {
    orgId: string;
    accountId: string;
    requesterUserId: string;
    status: TPamAccessRequestStatus;
    justification: string;
    ttlMinutes: number;
    isBreakGlass: boolean;
    approverUserId?: string | null;
    reviewedAt?: Date | null;
    expiresAt?: Date | null;
  }): Promise<TPamAccessRequestRow> => {
    try {
      const [row] = await db<TPamAccessRequestRow>("ce_pam_access_requests")
        .insert(data)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateAccessRequest" });
    }
  };

  const updateAccessRequest = async (
    orgId: string,
    id: string,
    data: Partial<{
      status: TPamAccessRequestStatus;
      approverUserId: string | null;
      reviewComment: string | null;
      reviewedAt: Date | null;
      expiresAt: Date | null;
    }>
  ): Promise<TPamAccessRequestRow | null> => {
    try {
      const [row] = await db<TPamAccessRequestRow>("ce_pam_access_requests")
        .where({ orgId, id })
        .update({ ...data, updatedAt: new Date() })
        .returning("*");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateAccessRequest" });
    }
  };

  // Sessions
  const listSessions = async (orgId: string, limit = 100): Promise<TPamSessionRow[]> => {
    try {
      return await db.replicaNode()<TPamSessionRow>("ce_pam_sessions")
        .where({ orgId })
        .orderBy("startedAt", "desc")
        .limit(limit);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListSessions" });
    }
  };

  const findSessionById = async (orgId: string, id: string): Promise<TPamSessionRow | null> => {
    try {
      const row = await db.replicaNode()<TPamSessionRow>("ce_pam_sessions")
        .where({ orgId, id })
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindSessionById" });
    }
  };

  const createSession = async (data: {
    orgId: string;
    accountId: string;
    userId: string;
    accessRequestId: string | null;
    protocol: TPamResourceType;
    clientIp: string | null;
    expiresAt: Date;
  }): Promise<TPamSessionRow> => {
    try {
      const [row] = await db<TPamSessionRow>("ce_pam_sessions")
        .insert({ ...data, status: "active" })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateSession" });
    }
  };

  const updateSessionStatus = async (
    orgId: string,
    id: string,
    status: TPamSessionStatus,
    terminatedByUserId?: string | null
  ): Promise<TPamSessionRow | null> => {
    try {
      const [row] = await db<TPamSessionRow>("ce_pam_sessions")
        .where({ orgId, id })
        .update({
          status,
          endedAt: new Date(),
          ...(terminatedByUserId !== undefined ? { terminatedByUserId } : {})
        })
        .returning("*");
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateSessionStatus" });
    }
  };

  // Activities & Recordings
  const createSessionActivity = async (data: {
    sessionId: string;
    orgId: string;
    eventType: string;
    payload: string;
    durationMs?: number | null;
    blocked?: boolean;
  }): Promise<TPamSessionActivityRow> => {
    try {
      const [row] = await db<TPamSessionActivityRow>("ce_pam_session_activities")
        .insert({
          sessionId: data.sessionId,
          orgId: data.orgId,
          eventType: data.eventType,
          payload: data.payload,
          durationMs: data.durationMs ?? null,
          blocked: data.blocked ?? false
        })
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateSessionActivity" });
    }
  };

  const listSessionActivities = async (
    orgId: string,
    sessionId: string,
    search?: string
  ): Promise<TPamSessionActivityRow[]> => {
    try {
      let query = db.replicaNode()<TPamSessionActivityRow>("ce_pam_session_activities")
        .where({ orgId, sessionId });
      if (search && search.trim()) {
        query = query.andWhereRaw("LOWER(payload) LIKE ?", [`%${search.trim().toLowerCase()}%`]);
      }
      return await query.orderBy("occurredAt", "asc");
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListSessionActivities" });
    }
  };

  const createSessionRecording = async (data: {
    id?: string;
    sessionId: string;
    orgId: string;
    format: TPamRecordingFormat;
    storageBackend: TPamRecordingStorageBackend;
    encryptedBlob: Buffer | null;
    storageUri: string | null;
    sizeBytes: number;
    durationMs: number;
  }): Promise<TPamSessionRecordingRow> => {
    try {
      const [row] = await db<TPamSessionRecordingRow>("ce_pam_session_recordings")
        .insert(data)
        .returning("*");
      return row;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateSessionRecording" });
    }
  };

  const findLatestSessionRecording = async (
    orgId: string,
    sessionId: string
  ): Promise<TPamSessionRecordingRow | null> => {
    try {
      const row = await db.replicaNode()<TPamSessionRecordingRow>("ce_pam_session_recordings")
        .where({ orgId, sessionId })
        .orderBy("createdAt", "desc")
        .first();
      return row ?? null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindLatestSessionRecording" });
    }
  };

  // Discovery
  const listDiscoverySources = async (orgId: string): Promise<TPamDiscoverySourceRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamDiscoverySourceRow>("ce_pam_discovery_sources")
        .where({ orgId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeDiscoverySource);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListDiscoverySources" });
    }
  };

  const findDiscoverySourceById = async (
    orgId: string,
    id: string
  ): Promise<TPamDiscoverySourceRow | null> => {
    try {
      const row = await db.replicaNode()<TPamDiscoverySourceRow>("ce_pam_discovery_sources")
        .where({ orgId, id })
        .first();
      return row ? normalizeDiscoverySource(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindDiscoverySourceById" });
    }
  };

  const createDiscoverySource = async (data: {
    orgId: string;
    name: string;
    provider: TPamDiscoverySourceRow["provider"];
    config: Record<string, unknown>;
  }): Promise<TPamDiscoverySourceRow> => {
    try {
      const [row] = await db<TPamDiscoverySourceRow>("ce_pam_discovery_sources")
        .insert({
          orgId: data.orgId,
          name: data.name,
          provider: data.provider,
          config: JSON.stringify(data.config) as unknown as Record<string, unknown>
        })
        .returning("*");
      return normalizeDiscoverySource(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateDiscoverySource" });
    }
  };

  const updateDiscoverySourceScanned = async (orgId: string, id: string): Promise<void> => {
    try {
      await db("ce_pam_discovery_sources")
        .where({ orgId, id })
        .update({ lastScannedAt: new Date(), updatedAt: new Date() });
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateDiscoverySourceScanned" });
    }
  };

  const deleteDiscoverySource = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_discovery_sources").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteDiscoverySource" });
    }
  };

  const listDiscoveredAssets = async (orgId: string): Promise<TPamDiscoveredAssetRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
        .where({ orgId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizeDiscoveredAsset);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListDiscoveredAssets" });
    }
  };

  const findDiscoveredAssetById = async (
    orgId: string,
    id: string
  ): Promise<TPamDiscoveredAssetRow | null> => {
    try {
      const row = await db.replicaNode()<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
        .where({ orgId, id })
        .first();
      return row ? normalizeDiscoveredAsset(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamFindDiscoveredAssetById" });
    }
  };

  const createDiscoveredAsset = async (data: {
    orgId: string;
    sourceId: string;
    name: string;
    resourceType: TPamResourceType;
    host: string;
    port: number;
    metadata: Record<string, unknown>;
  }): Promise<TPamDiscoveredAssetRow> => {
    try {
      const [row] = await db<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
        .insert({
          orgId: data.orgId,
          sourceId: data.sourceId,
          name: data.name,
          resourceType: data.resourceType,
          host: data.host,
          port: data.port,
          metadata: JSON.stringify(data.metadata) as unknown as Record<string, unknown>,
          status: "discovered"
        })
        .returning("*");
      return normalizeDiscoveredAsset(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateDiscoveredAsset" });
    }
  };

  const markDiscoveredAssetImported = async (
    orgId: string,
    id: string,
    resourceId: string
  ): Promise<TPamDiscoveredAssetRow | null> => {
    try {
      const [row] = await db<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
        .where({ orgId, id })
        .update({ status: "imported", importedResourceId: resourceId, updatedAt: new Date() })
        .returning("*");
      return row ? normalizeDiscoveredAsset(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamMarkDiscoveredAssetImported" });
    }
  };

  // Device Posture Policies
  const listDevicePosturePolicies = async (orgId: string): Promise<TPamDevicePosturePolicyRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamDevicePosturePolicyRow>(
        "ce_pam_device_posture_policies"
      )
        .where({ orgId })
        .orderBy("createdAt", "desc");
      return rows.map(normalizePosturePolicy);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListDevicePosturePolicies" });
    }
  };

  const createDevicePosturePolicy = async (data: {
    orgId: string;
    name: string;
    isActive: boolean;
    rules: TPamDevicePostureRules;
  }): Promise<TPamDevicePosturePolicyRow> => {
    try {
      const [row] = await db<TPamDevicePosturePolicyRow>("ce_pam_device_posture_policies")
        .insert({
          orgId: data.orgId,
          name: data.name,
          isActive: data.isActive,
          rules: JSON.stringify(data.rules) as unknown as TPamDevicePostureRules
        })
        .returning("*");
      return normalizePosturePolicy(row);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamCreateDevicePosturePolicy" });
    }
  };

  const updateDevicePosturePolicy = async (
    orgId: string,
    id: string,
    data: { name?: string; isActive?: boolean; rules?: TPamDevicePostureRules }
  ): Promise<TPamDevicePosturePolicyRow | null> => {
    try {
      const payload: Record<string, unknown> = { updatedAt: new Date() };
      if (data.name !== undefined) payload.name = data.name;
      if (data.isActive !== undefined) payload.isActive = data.isActive;
      if (data.rules !== undefined) payload.rules = JSON.stringify(data.rules);
      const [row] = await db<TPamDevicePosturePolicyRow>("ce_pam_device_posture_policies")
        .where({ orgId, id })
        .update(payload)
        .returning("*");
      return row ? normalizePosturePolicy(row) : null;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateDevicePosturePolicy" });
    }
  };

  const deleteDevicePosturePolicy = async (orgId: string, id: string): Promise<boolean> => {
    try {
      const count = await db("ce_pam_device_posture_policies").where({ orgId, id }).del();
      return count > 0;
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamDeleteDevicePosturePolicy" });
    }
  };

  const listAllResourcesForSweep = async (): Promise<TPamResourceRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamResourceRow>("ce_pam_resources").limit(500);
      return rows.map(normalizeResource);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListAllResourcesForSweep" });
    }
  };

  const updateResourceHealth = async (
    orgId: string,
    id: string,
    healthStatus: TPamHealthStatus,
    healthMessage: string
  ): Promise<void> => {
    try {
      await db("ce_pam_resources")
        .where({ orgId, id })
        .update({ healthStatus, healthMessage, lastCheckedAt: new Date() });
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpdateResourceHealth" });
    }
  };

  const listDueRotationAccounts = async (now: Date): Promise<TPamAccountRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamAccountRow>("ce_pam_accounts")
        .where({ rotationEnabled: true })
        .andWhere("nextRotationAt", "<=", now)
        .limit(200);
      return rows.map(normalizeAccount);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListDueRotationAccounts" });
    }
  };

  const listAllDiscoverySourcesForSweep = async (): Promise<TPamDiscoverySourceRow[]> => {
    try {
      const rows = await db.replicaNode()<TPamDiscoverySourceRow>("ce_pam_discovery_sources").limit(200);
      return rows.map(normalizeDiscoverySource);
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamListAllDiscoverySourcesForSweep" });
    }
  };

  const upsertDiscoveredAsset = async (data: {
    orgId: string;
    sourceId: string;
    externalId: string;
    name: string;
    resourceType: TPamResourceType;
    host: string;
    port: number;
    metadata?: Record<string, unknown>;
  }): Promise<TPamDiscoveredAssetRow> => {
    try {
      const existing = await db<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
        .where({ orgId: data.orgId, sourceId: data.sourceId, host: data.host, port: data.port })
        .first();
      const mergedMetadata = { ...(data.metadata ?? {}), externalId: data.externalId };
      if (existing) {
        const [updated] = await db<TPamDiscoveredAssetRow>("ce_pam_discovered_assets")
          .where({ id: existing.id })
          .update({
            name: data.name,
            metadata: mergedMetadata
          })
          .returning("*");
        return normalizeDiscoveredAsset(updated);
      }
      return await createDiscoveredAsset({
        orgId: data.orgId,
        sourceId: data.sourceId,
        name: data.name,
        resourceType: data.resourceType,
        host: data.host,
        port: data.port,
        metadata: mergedMetadata
      });
    } catch (error) {
      throw new DatabaseError({ error, name: "CePamUpsertDiscoveredAsset" });
    }
  };

  const getRecordingSettings = async (orgId: string) => {
    const row = await db.replicaNode()("ce_pam_settings").where({ orgId }).first();
    return row ?? null;
  };

  const upsertRecordingSettings = async (
    orgId: string,
    data: {
      recordingStorageBackend: "db" | "s3";
      recordingRetentionDays: number;
      s3Bucket?: string | null;
      s3Region?: string | null;
      s3Endpoint?: string | null;
      s3ForcePathStyle?: boolean;
      encryptedS3Credentials?: Buffer | null;
    }
  ) => {
    const existing = await db("ce_pam_settings").where({ orgId }).first();
    if (existing) {
      const [updated] = await db("ce_pam_settings")
        .where({ orgId })
        .update({
          recordingStorageBackend: data.recordingStorageBackend,
          recordingRetentionDays: data.recordingRetentionDays,
          s3Bucket: data.s3Bucket ?? null,
          s3Region: data.s3Region ?? null,
          s3Endpoint: data.s3Endpoint ?? null,
          s3ForcePathStyle: Boolean(data.s3ForcePathStyle),
          ...(data.encryptedS3Credentials !== undefined
            ? { encryptedS3Credentials: data.encryptedS3Credentials }
            : {}),
          updated_at: new Date()
        })
        .returning("*");
      return updated;
    }
    const [inserted] = await db("ce_pam_settings")
      .insert({
        orgId,
        recordingStorageBackend: data.recordingStorageBackend,
        recordingRetentionDays: data.recordingRetentionDays,
        s3Bucket: data.s3Bucket ?? null,
        s3Region: data.s3Region ?? null,
        s3Endpoint: data.s3Endpoint ?? null,
        s3ForcePathStyle: Boolean(data.s3ForcePathStyle),
        encryptedS3Credentials: data.encryptedS3Credentials ?? null
      })
      .returning("*");
    return inserted;
  };

  const listApprovalPolicies = async (orgId: string) =>
    db.replicaNode()("ce_pam_approval_policies").where({ orgId }).orderBy("created_at", "desc");

  const createApprovalPolicy = async (data: {
    orgId: string;
    name: string;
    targetType: string;
    targetId: string;
    approverUserIds: string[];
    approverGroupIds: string[];
    approvalsRequired: number;
    allowSelfApproval: boolean;
    maxTtlMinutes: number;
    isActive: boolean;
  }) => {
    const [row] = await db("ce_pam_approval_policies")
      .insert({
        ...data,
        approverUserIds: JSON.stringify(data.approverUserIds),
        approverGroupIds: JSON.stringify(data.approverGroupIds)
      })
      .returning("*");
    return row;
  };

  const updateApprovalPolicy = async (
    orgId: string,
    id: string,
    updates: Record<string, unknown>
  ) => {
    const patch: Record<string, unknown> = { updated_at: new Date() };
    if (updates.name !== undefined) patch.name = updates.name;
    if (updates.approverUserIds !== undefined)
      patch.approverUserIds = JSON.stringify(updates.approverUserIds);
    if (updates.approverGroupIds !== undefined)
      patch.approverGroupIds = JSON.stringify(updates.approverGroupIds);
    if (updates.approvalsRequired !== undefined)
      patch.approvalsRequired = updates.approvalsRequired;
    if (updates.allowSelfApproval !== undefined)
      patch.allowSelfApproval = updates.allowSelfApproval;
    if (updates.maxTtlMinutes !== undefined) patch.maxTtlMinutes = updates.maxTtlMinutes;
    if (updates.isActive !== undefined) patch.isActive = updates.isActive;
    const [row] = await db("ce_pam_approval_policies")
      .where({ id, orgId })
      .update(patch)
      .returning("*");
    return row ?? null;
  };

  const deleteApprovalPolicy = async (orgId: string, id: string) => {
    const count = await db("ce_pam_approval_policies").where({ id, orgId }).del();
    return count > 0;
  };

  const expireStaleSessions = async (now: Date = new Date()): Promise<number> => {
    return db("ce_pam_sessions")
      .where({ status: "active" })
      .whereNotNull("expiresAt")
      .andWhere("expiresAt", "<=", now)
      .update({ status: "terminated", endedAt: now })
      .catch(() => 0);
  };

  const expireStaleApprovalRequests = async (now: Date = new Date()): Promise<number> => {
    return db("ce_pam_access_requests")
      .where({ status: "pending" })
      .whereNotNull("expiresAt")
      .andWhere("expiresAt", "<=", now)
      .update({ status: "expired" })
      .catch(() => 0);
  };

  const pruneExpiredRecordings = async (retentionDays = 90): Promise<number> => {
    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);
    return db("ce_pam_session_recordings").where("createdAt", "<", cutoff).del().catch(() => 0);
  };

  return {
    listFolders,
    createFolder,
    updateFolder,
    deleteFolder,
    listResources,
    findResourceById,
    createResource,
    updateResource,
    deleteResource,
    listAllResourcesForSweep,
    updateResourceHealth,
    listAccounts,
    findAccountById,
    createAccount,
    updateAccount,
    deleteAccount,
    listDueRotationAccounts,
    listTemplates,
    createTemplate,
    updateTemplate,
    deleteTemplate,
    listAccessRequests,
    findAccessRequestById,
    findActiveApprovedGrant,
    createAccessRequest,
    updateAccessRequest,
    listSessions,
    findSessionById,
    createSession,
    updateSessionStatus,
    createSessionActivity,
    listSessionActivities,
    createSessionRecording,
    findLatestSessionRecording,
    listDiscoverySources,
    findDiscoverySourceById,
    createDiscoverySource,
    updateDiscoverySourceScanned,
    deleteDiscoverySource,
    listAllDiscoverySourcesForSweep,
    listDiscoveredAssets,
    findDiscoveredAssetById,
    createDiscoveredAsset,
    upsertDiscoveredAsset,
    markDiscoveredAssetImported,
    listDevicePosturePolicies,
    createDevicePosturePolicy,
    updateDevicePosturePolicy,
    deleteDevicePosturePolicy,
    getRecordingSettings,
    upsertRecordingSettings,
    listApprovalPolicies,
    createApprovalPolicy,
    updateApprovalPolicy,
    deleteApprovalPolicy,
    expireStaleSessions,
    expireStaleApprovalRequests,
    pruneExpiredRecordings
  };
};
