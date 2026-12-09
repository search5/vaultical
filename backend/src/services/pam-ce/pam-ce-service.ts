import crypto from "node:crypto";

import { TActorContext } from "@app/domains/lib/actor-context";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { TKeyStoreFactory } from "@app/keystore/keystore";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";

import {
  createPamSessionBrokerRuntime,
  executeBrokeredSqlQuery,
  inspectSessionSchema as inspectBrokerSessionSchema,
  proxyWebSessionRequest,
  rotateTargetAccountPassword,
  runResourceHeartbeat
} from "./pam-ce-broker";
import { TPamCeDALFactory } from "./pam-ce-dal";
import { runDiscoveryConnectorScan } from "./pam-ce-discovery";
import {
  classifySqlStatement,
  DEFAULT_PORT_BY_RESOURCE_TYPE,
  evaluateDevicePosture,
  formatSessionsCsv,
  generateStrongPassword,
  isSqlStatementBlocked,
  validateResourceHostAndPort
} from "./pam-ce-fns";
import { createDualPamRecordingStorage, TS3PamRecordingStorageConfig } from "./pam-ce-recording-storage";
import { createPamCeScheduler } from "./pam-ce-scheduler";
import {
  TPamAccountCredentials,
  TPamAccountPolicyConfig,
  TPamAccountPublic,
  TPamAccountRow,
  TPamAuthType,
  TPamDevicePostureRules,
  TPamDevicePostureSnapshot,
  TPamDiscoverySourceRow,
  TPamRecordingFormat,
  TPamRecordingStorageBackend,
  TPamResourceType
} from "./pam-ce-types";

const PAM_TICKET_PREFIX = "ce:pam:ticket:";
const PAM_TICKET_TTL_SECONDS = 60;

type TPamCeServiceDeps = {
  pamCeDAL: TPamCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  keyStore: Pick<TKeyStoreFactory, "setItemWithExpiry" | "getItemPrimary" | "deleteItem">;
  s3RecordingConfig?: TS3PamRecordingStorageConfig | null;
};

export type TPamCeServiceFactory = ReturnType<typeof pamCeServiceFactory>;

const toPublicAccount = (row: TPamAccountRow): TPamAccountPublic => ({
  id: row.id,
  orgId: row.orgId,
  resourceId: row.resourceId,
  name: row.name,
  username: row.username,
  authType: row.authType,
  hasCredentials: Boolean(row.encryptedCredentials),
  rotationEnabled: row.rotationEnabled,
  rotationIntervalDays: row.rotationIntervalDays,
  lastRotatedAt: row.lastRotatedAt,
  nextRotationAt: row.nextRotationAt,
  requireApproval: row.requireApproval,
  maxSessionTtlMinutes: row.maxSessionTtlMinutes,
  policyConfig: row.policyConfig,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

export const pamCeServiceFactory = ({
  pamCeDAL,
  orgPermissionService,
  kmsDataKeyService,
  keyStore,
  s3RecordingConfig
}: TPamCeServiceDeps) => {
  const recordingStorage = createDualPamRecordingStorage(s3RecordingConfig);
  const brokerRuntime = createPamSessionBrokerRuntime();

  const assertOrgMember = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Settings }) &&
        !permission.can({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member })) {
      throw new ForbiddenRequestError({ message: "You do not have permission to access PAM." });
    }
  };

  const assertOrgAdmin = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings })) {
      throw new ForbiddenRequestError({
        message: "You do not have permission to manage PAM resources."
      });
    }
  };

  const encryptBuffer = async (orgId: string, plainText: Buffer): Promise<Buffer> => {
    const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      orgId,
      type: KmsDataKey.Organization
    });
    return encryptor({ plainText }).cipherTextBlob;
  };

  const decryptBuffer = async (orgId: string, cipherTextBlob: Buffer): Promise<Buffer> => {
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      orgId,
      type: KmsDataKey.Organization
    });
    return decryptor({ cipherTextBlob });
  };

  const encryptCredentials = async (
    orgId: string,
    creds: TPamAccountCredentials
  ): Promise<Buffer> => encryptBuffer(orgId, Buffer.from(JSON.stringify(creds), "utf8"));

  const decryptCredentials = async (
    orgId: string,
    blob: Buffer
  ): Promise<TPamAccountCredentials> => {
    const plain = (await decryptBuffer(orgId, blob)).toString("utf8");
    return JSON.parse(plain) as TPamAccountCredentials;
  };

  const getActorUserId = (actor: TActorContext): string => {
    if (actor.principal.type !== "user") {
      throw new ForbiddenRequestError({ message: "Only user actors can perform this PAM action." });
    }
    return actor.principal.id;
  };

  // Phase 1: Folders
  const listFolders = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listFolders(actor.org.id);
  };

  const createFolder = async (
    actor: TActorContext,
    input: { name: string; description?: string | null; parentId?: string | null }
  ) => {
    await assertOrgAdmin(actor);
    const name = input.name.trim();
    if (!name) throw new BadRequestError({ message: "Folder name is required." });
    return pamCeDAL.createFolder({
      orgId: actor.org.id,
      name,
      description: input.description?.trim() || null,
      parentId: input.parentId ?? null
    });
  };

  const updateFolder = async (
    actor: TActorContext,
    folderId: string,
    input: { name?: string; description?: string | null; parentId?: string | null }
  ) => {
    await assertOrgAdmin(actor);
    const updated = await pamCeDAL.updateFolder(actor.org.id, folderId, input);
    if (!updated) throw new NotFoundError({ message: `PAM folder '${folderId}' not found.` });
    return updated;
  };

  const deleteFolder = async (actor: TActorContext, folderId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteFolder(actor.org.id, folderId);
    if (!deleted) throw new NotFoundError({ message: `PAM folder '${folderId}' not found.` });
    return { deleted: true };
  };

  // Phase 1: Resources
  const listResources = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listResources(actor.org.id);
  };

  const getResource = async (actor: TActorContext, resourceId: string) => {
    await assertOrgMember(actor);
    const resource = await pamCeDAL.findResourceById(actor.org.id, resourceId);
    if (!resource) throw new NotFoundError({ message: `PAM resource '${resourceId}' not found.` });
    return resource;
  };

  const createResource = async (
    actor: TActorContext,
    input: {
      name: string;
      resourceType: TPamResourceType;
      host: string;
      port?: number;
      folderId?: string | null;
      connectionConfig?: Record<string, unknown>;
      caCert?: string | null;
      tlsRejectUnauthorized?: boolean;
    }
  ) => {
    await assertOrgAdmin(actor);
    const name = input.name.trim();
    if (!name) throw new BadRequestError({ message: "Resource name is required." });
    const port = input.port ?? DEFAULT_PORT_BY_RESOURCE_TYPE[input.resourceType];
    const validated = validateResourceHostAndPort(input.host, port);
    return pamCeDAL.createResource({
      orgId: actor.org.id,
      folderId: input.folderId ?? null,
      name,
      resourceType: input.resourceType,
      host: validated.host,
      port: validated.port,
      connectionConfig: input.connectionConfig ?? {},
      caCert: input.caCert ?? null,
      tlsRejectUnauthorized: input.tlsRejectUnauthorized ?? true
    });
  };

  const updateResource = async (
    actor: TActorContext,
    resourceId: string,
    input: Partial<{
      folderId: string | null;
      name: string;
      host: string;
      port: number;
      connectionConfig: Record<string, unknown>;
      caCert: string | null;
      tlsRejectUnauthorized: boolean;
    }>
  ) => {
    await assertOrgAdmin(actor);
    if (input.host !== undefined && input.port !== undefined) {
      validateResourceHostAndPort(input.host, input.port);
    }
    const updated = await pamCeDAL.updateResource(actor.org.id, resourceId, input);
    if (!updated) throw new NotFoundError({ message: `PAM resource '${resourceId}' not found.` });
    return updated;
  };

  const deleteResource = async (actor: TActorContext, resourceId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteResource(actor.org.id, resourceId);
    if (!deleted) throw new NotFoundError({ message: `PAM resource '${resourceId}' not found.` });
    return { deleted: true };
  };

  const heartbeatResource = async (actor: TActorContext, resourceId: string) => {
    await assertOrgMember(actor);
    const resource = await pamCeDAL.findResourceById(actor.org.id, resourceId);
    if (!resource) throw new NotFoundError({ message: `PAM resource '${resourceId}' not found.` });

    const accounts = await pamCeDAL.listAccounts(actor.org.id, resource.id);
    let accountCreds: { username: string; credentials: TPamAccountCredentials } | undefined;
    if (accounts.length > 0) {
      const creds = await decryptCredentials(actor.org.id, accounts[0].encryptedCredentials);
      accountCreds = { username: accounts[0].username, credentials: creds };
    }

    const result = await runResourceHeartbeat(resource, accountCreds);
    const updated = await pamCeDAL.updateResource(actor.org.id, resource.id, {
      healthStatus: result.healthy ? "healthy" : "unhealthy",
      healthMessage: result.message,
      lastCheckedAt: new Date()
    });
    return {
      resource: updated ?? resource,
      healthy: result.healthy,
      latencyMs: result.latencyMs,
      message: result.message
    };
  };

  // Phase 1: Accounts & Rotation
  const listAccounts = async (actor: TActorContext, resourceId?: string) => {
    await assertOrgMember(actor);
    const rows = await pamCeDAL.listAccounts(actor.org.id, resourceId);
    return rows.map(toPublicAccount);
  };

  const createAccount = async (
    actor: TActorContext,
    input: {
      resourceId: string;
      name: string;
      username: string;
      authType?: TPamAuthType;
      credentials: TPamAccountCredentials;
      rotationEnabled?: boolean;
      rotationIntervalDays?: number | null;
      requireApproval?: boolean;
      maxSessionTtlMinutes?: number;
      policyConfig?: TPamAccountPolicyConfig;
    }
  ) => {
    await assertOrgAdmin(actor);
    const resource = await pamCeDAL.findResourceById(actor.org.id, input.resourceId);
    if (!resource) {
      throw new NotFoundError({ message: `PAM resource '${input.resourceId}' not found.` });
    }
    const encryptedCredentials = await encryptCredentials(actor.org.id, input.credentials);
    const interval = input.rotationIntervalDays ?? null;
    const nextRotationAt =
      input.rotationEnabled && interval ? new Date(Date.now() + interval * 86_400_000) : null;

    const row = await pamCeDAL.createAccount({
      orgId: actor.org.id,
      resourceId: input.resourceId,
      name: input.name.trim(),
      username: input.username.trim(),
      authType: input.authType ?? "password",
      encryptedCredentials,
      rotationEnabled: Boolean(input.rotationEnabled),
      rotationIntervalDays: interval,
      nextRotationAt,
      requireApproval: Boolean(input.requireApproval),
      maxSessionTtlMinutes: input.maxSessionTtlMinutes ?? 60,
      policyConfig: input.policyConfig ?? {}
    });
    return toPublicAccount(row);
  };

  const updateAccount = async (
    actor: TActorContext,
    accountId: string,
    input: Partial<{
      name: string;
      username: string;
      authType: TPamAuthType;
      credentials: TPamAccountCredentials;
      rotationEnabled: boolean;
      rotationIntervalDays: number | null;
      requireApproval: boolean;
      maxSessionTtlMinutes: number;
      policyConfig: TPamAccountPolicyConfig;
    }>
  ) => {
    await assertOrgAdmin(actor);
    const encryptedCredentials = input.credentials
      ? await encryptCredentials(actor.org.id, input.credentials)
      : undefined;
    const updated = await pamCeDAL.updateAccount(actor.org.id, accountId, {
      name: input.name,
      username: input.username,
      authType: input.authType,
      ...(encryptedCredentials ? { encryptedCredentials } : {}),
      rotationEnabled: input.rotationEnabled,
      rotationIntervalDays: input.rotationIntervalDays,
      requireApproval: input.requireApproval,
      maxSessionTtlMinutes: input.maxSessionTtlMinutes,
      policyConfig: input.policyConfig
    });
    if (!updated) throw new NotFoundError({ message: `PAM account '${accountId}' not found.` });
    return toPublicAccount(updated);
  };

  const deleteAccount = async (actor: TActorContext, accountId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteAccount(actor.org.id, accountId);
    if (!deleted) throw new NotFoundError({ message: `PAM account '${accountId}' not found.` });
    return { deleted: true };
  };

  const rotateAccount = async (
    actor: TActorContext,
    accountId: string,
    opts?: { newPassword?: string; skipRemoteUpdate?: boolean }
  ) => {
    await assertOrgAdmin(actor);
    const account = await pamCeDAL.findAccountById(actor.org.id, accountId);
    if (!account) throw new NotFoundError({ message: `PAM account '${accountId}' not found.` });
    const resource = await pamCeDAL.findResourceById(actor.org.id, account.resourceId);
    if (!resource) {
      throw new NotFoundError({ message: `PAM resource '${account.resourceId}' not found.` });
    }

    const currentCreds = await decryptCredentials(actor.org.id, account.encryptedCredentials);
    const nextPassword = opts?.newPassword?.trim() || generateStrongPassword(28);

    if (!opts?.skipRemoteUpdate && (resource.resourceType === "postgres" || resource.resourceType === "mysql")) {
      try {
        await rotateTargetAccountPassword(resource, account.username, currentCreds, nextPassword);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Remote password rotation failed";
        throw new BadRequestError({
          message: `Credential rotation failed on target server (existing credentials preserved): ${msg}`
        });
      }
    }

    const nextCreds: TPamAccountCredentials = { ...currentCreds, password: nextPassword };
    const encryptedCredentials = await encryptCredentials(actor.org.id, nextCreds);
    const now = new Date();
    const nextRotationAt =
      account.rotationEnabled && account.rotationIntervalDays
        ? new Date(now.getTime() + account.rotationIntervalDays * 86_400_000)
        : null;

    const updated = await pamCeDAL.updateAccount(actor.org.id, account.id, {
      encryptedCredentials,
      lastRotatedAt: now,
      nextRotationAt
    });
    return {
      account: toPublicAccount(updated ?? account),
      rotatedAt: now
    };
  };

  // Phase 1: Templates
  const listTemplates = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listTemplates(actor.org.id);
  };

  const createTemplate = async (
    actor: TActorContext,
    input: { name: string; resourceType: TPamResourceType; defaults: Record<string, unknown> }
  ) => {
    await assertOrgAdmin(actor);
    return pamCeDAL.createTemplate({
      orgId: actor.org.id,
      name: input.name.trim(),
      resourceType: input.resourceType,
      defaults: input.defaults
    });
  };

  const updateTemplate = async (
    actor: TActorContext,
    templateId: string,
    input: { name?: string; defaults?: Record<string, unknown> }
  ) => {
    await assertOrgAdmin(actor);
    const updated = await pamCeDAL.updateTemplate(actor.org.id, templateId, input);
    if (!updated) throw new NotFoundError({ message: `PAM template '${templateId}' not found.` });
    return updated;
  };

  const deleteTemplate = async (actor: TActorContext, templateId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteTemplate(actor.org.id, templateId);
    if (!deleted) throw new NotFoundError({ message: `PAM template '${templateId}' not found.` });
    return { deleted: true };
  };

  // Phase 2: JIT Access Requests & Break-Glass
  const listAccessRequests = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listAccessRequests(actor.org.id);
  };

  const createAccessRequest = async (
    actor: TActorContext,
    input: { accountId: string; justification: string; ttlMinutes?: number; isBreakGlass?: boolean }
  ) => {
    await assertOrgMember(actor);
    const userId = getActorUserId(actor);
    const account = await pamCeDAL.findAccountById(actor.org.id, input.accountId);
    if (!account) throw new NotFoundError({ message: `PAM account '${input.accountId}' not found.` });

    const justification = input.justification.trim();
    if (!justification) {
      throw new BadRequestError({ message: "Justification is required for PAM access requests." });
    }
    const ttlMinutes = Math.min(
      Math.max(1, input.ttlMinutes ?? account.maxSessionTtlMinutes),
      account.maxSessionTtlMinutes
    );
    const isBreakGlass = Boolean(input.isBreakGlass);
    const now = new Date();

    return pamCeDAL.createAccessRequest({
      orgId: actor.org.id,
      accountId: account.id,
      requesterUserId: userId,
      status: isBreakGlass ? "approved" : "pending",
      justification,
      ttlMinutes,
      isBreakGlass,
      approverUserId: isBreakGlass ? userId : null,
      reviewedAt: isBreakGlass ? now : null,
      expiresAt: isBreakGlass ? new Date(now.getTime() + ttlMinutes * 60_000) : null
    });
  };

  const reviewAccessRequest = async (
    actor: TActorContext,
    requestId: string,
    decision: "approved" | "rejected",
    comment?: string
  ) => {
    await assertOrgAdmin(actor);
    const reviewerId = getActorUserId(actor);
    const existing = await pamCeDAL.findAccessRequestById(actor.org.id, requestId);
    if (!existing) {
      throw new NotFoundError({ message: `PAM access request '${requestId}' not found.` });
    }
    if (existing.status !== "pending") {
      throw new BadRequestError({
        message: `Access request is already '${existing.status}' and cannot be reviewed again.`
      });
    }
    const now = new Date();
    const updated = await pamCeDAL.updateAccessRequest(actor.org.id, requestId, {
      status: decision,
      approverUserId: reviewerId,
      reviewComment: comment?.trim() || null,
      reviewedAt: now,
      expiresAt:
        decision === "approved" ? new Date(now.getTime() + existing.ttlMinutes * 60_000) : null
    });
    return updated!;
  };

  // Phase 2 & 4: Session Ticket Issuance + Device Posture Enforcement
  const issueSessionTicket = async (
    actor: TActorContext,
    accountId: string,
    opts: {
      clientIp: string;
      ttlMinutes?: number;
      devicePosture?: TPamDevicePostureSnapshot;
      enableNativeTcp?: boolean;
    }
  ) => {
    await assertOrgMember(actor);
    const userId = getActorUserId(actor);
    const account = await pamCeDAL.findAccountById(actor.org.id, accountId);
    if (!account) throw new NotFoundError({ message: `PAM account '${accountId}' not found.` });
    const resource = await pamCeDAL.findResourceById(actor.org.id, account.resourceId);
    if (!resource) {
      throw new NotFoundError({ message: `PAM resource '${account.resourceId}' not found.` });
    }

    // Phase 4: Evaluate active device posture policies
    const posturePolicies = await pamCeDAL.listDevicePosturePolicies(actor.org.id);
    const postureResult = evaluateDevicePosture(opts.devicePosture, posturePolicies);
    if (!postureResult.compliant) {
      throw new ForbiddenRequestError({
        message: `Device posture check failed: ${postureResult.violations.join("; ")}`
      });
    }

    // Phase 2: Enforce JIT approval grant if required
    let accessRequestId: string | null = null;
    let ttlMinutes = Math.min(
      Math.max(1, opts.ttlMinutes ?? account.maxSessionTtlMinutes),
      account.maxSessionTtlMinutes
    );

    if (account.requireApproval) {
      const grant = await pamCeDAL.findActiveApprovedGrant(actor.org.id, account.id, userId);
      if (!grant) {
        throw new ForbiddenRequestError({
          message:
            "This PAM account requires an approved JIT access request (or break-glass grant) before starting a session."
        });
      }
      accessRequestId = grant.id;
      if (grant.expiresAt) {
        const remainingMin = Math.max(
          1,
          Math.ceil((new Date(grant.expiresAt).getTime() - Date.now()) / 60_000)
        );
        ttlMinutes = Math.min(ttlMinutes, remainingMin);
      }
    }

    const expiresAt = new Date(Date.now() + ttlMinutes * 60_000);
    const session = await pamCeDAL.createSession({
      orgId: actor.org.id,
      accountId: account.id,
      userId,
      accessRequestId,
      protocol: resource.resourceType,
      clientIp: opts.clientIp,
      expiresAt
    });

    const ticket = `pam_tkt_${crypto.randomBytes(24).toString("hex")}`;
    await keyStore.setItemWithExpiry(
      `${PAM_TICKET_PREFIX}${ticket}`,
      PAM_TICKET_TTL_SECONDS,
      JSON.stringify({ orgId: actor.org.id, sessionId: session.id, userId })
    );

    let nativeTcp: { listenHost: string; listenPort: number } | null = null;
    if (opts.enableNativeTcp && account.policyConfig.allowNativeTcp !== false) {
      nativeTcp = await brokerRuntime.openNativeTcpProxy({
        sessionId: session.id,
        targetHost: resource.host,
        targetPort: resource.port,
        expiresAt,
        onDataActivity: () => {}
      });
    }

    await pamCeDAL.createSessionActivity({
      sessionId: session.id,
      orgId: actor.org.id,
      eventType: "session_started",
      payload: `Started ${resource.resourceType} session for ${account.name} (${resource.host}:${resource.port})`
    });

    let wsPath: string | null = null;
    if (resource.resourceType === "ssh") {
      wsPath = `/api/v1/ce/pam/ws/ssh/${session.id}?ticket=${ticket}`;
    } else if (resource.resourceType === "rdp") {
      wsPath = `/api/v1/ce/pam/ws/rdp/${session.id}?ticket=${ticket}`;
    }

    return {
      session,
      ticket,
      ticketExpiresInSeconds: PAM_TICKET_TTL_SECONDS,
      nativeTcp,
      webProxyPath:
        resource.resourceType === "web" || resource.resourceType === "kubernetes"
          ? `/api/v1/ce/pam/web-proxy/${session.id}/`
          : null,
      wsPath
    };
  };

  const consumeSessionTicket = async (ticket: string) => {
    const key = `${PAM_TICKET_PREFIX}${ticket}`;
    const raw = await keyStore.getItemPrimary(key);
    await keyStore.deleteItem(key);
    if (!raw) {
      throw new ForbiddenRequestError({ message: "Invalid or expired PAM session ticket." });
    }
    return JSON.parse(raw) as { orgId: string; sessionId: string; userId: string };
  };

  const listSessions = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listSessions(actor.org.id);
  };

  const getSession = async (actor: TActorContext, sessionId: string) => {
    await assertOrgMember(actor);
    const session = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!session) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });
    return session;
  };

  const terminateSession = async (actor: TActorContext, sessionId: string) => {
    await assertOrgAdmin(actor);
    const adminUserId = getActorUserId(actor);
    const existing = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!existing) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });

    brokerRuntime.terminateSessionRuntime(sessionId);
    const updated = await pamCeDAL.updateSessionStatus(
      actor.org.id,
      sessionId,
      "terminated",
      adminUserId
    );
    await pamCeDAL.createSessionActivity({
      sessionId,
      orgId: actor.org.id,
      eventType: "session_terminated",
      payload: `Session forcefully terminated by admin (${adminUserId})`
    });
    return updated!;
  };

  // Step 2A: Web SQL Console Execution
  const executeSessionSql = async (actor: TActorContext, sessionId: string, sql: string) => {
    await assertOrgMember(actor);
    const session = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!session) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });
    if (session.status !== "active" || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({ message: "PAM session is no longer active." });
    }

    const account = await pamCeDAL.findAccountById(actor.org.id, session.accountId);
    if (!account) throw new NotFoundError({ message: "PAM account not found." });
    const resource = await pamCeDAL.findResourceById(actor.org.id, account.resourceId);
    if (!resource) throw new NotFoundError({ message: "PAM resource not found." });

    const policyCheck = isSqlStatementBlocked(sql, account.policyConfig);
    if (policyCheck.blocked) {
      await pamCeDAL.createSessionActivity({
        sessionId: session.id,
        orgId: actor.org.id,
        eventType: "sql_blocked",
        payload: sql,
        blocked: true
      });
      throw new ForbiddenRequestError({ message: policyCheck.reason || "SQL blocked by policy." });
    }

    const credentials = await decryptCredentials(actor.org.id, account.encryptedCredentials);
    const result = await executeBrokeredSqlQuery({
      resource,
      username: account.username,
      credentials,
      sql
    });

    await pamCeDAL.createSessionActivity({
      sessionId: session.id,
      orgId: actor.org.id,
      eventType: `sql_${classifySqlStatement(sql).toLowerCase()}`,
      payload: sql,
      durationMs: result.durationMs,
      blocked: false
    });

    return result;
  };

  const inspectSessionSchema = async (actor: TActorContext, sessionId: string) => {
    await assertOrgMember(actor);
    const session = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!session) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });
    if (session.status !== "active" || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({ message: "PAM session is no longer active." });
    }
    const account = await pamCeDAL.findAccountById(actor.org.id, session.accountId);
    if (!account) throw new NotFoundError({ message: "PAM account not found." });
    const resource = await pamCeDAL.findResourceById(actor.org.id, account.resourceId);
    if (!resource) throw new NotFoundError({ message: "PAM resource not found." });
    const credentials = await decryptCredentials(actor.org.id, account.encryptedCredentials);
    return inspectBrokerSessionSchema({
      resource,
      username: account.username,
      credentials
    });
  };
  const executeWebProxy = async (
    actor: TActorContext,
    sessionId: string,
    opts: { method: string; subPath: string; body?: string; contentType?: string }
  ) => {
    await assertOrgMember(actor);
    const session = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!session) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });
    if (session.status !== "active" || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({ message: "PAM session is no longer active." });
    }
    const account = await pamCeDAL.findAccountById(actor.org.id, session.accountId);
    if (!account) throw new NotFoundError({ message: "PAM account not found." });
    const resource = await pamCeDAL.findResourceById(actor.org.id, account.resourceId);
    if (!resource || (resource.resourceType !== "web" && resource.resourceType !== "kubernetes")) {
      throw new BadRequestError({
        message: "Session is not attached to a web or kubernetes resource."
      });
    }

    const credentials = await decryptCredentials(actor.org.id, account.encryptedCredentials);
    const started = Date.now();
    const proxied = await proxyWebSessionRequest({
      resource,
      username: account.username,
      credentials,
      method: opts.method,
      subPath: opts.subPath,
      body: opts.body,
      contentType: opts.contentType
    });

    await pamCeDAL.createSessionActivity({
      sessionId: session.id,
      orgId: actor.org.id,
      eventType: "web_request",
      payload: `${opts.method} ${opts.subPath} -> HTTP ${proxied.status}`,
      durationMs: Date.now() - started
    });

    return proxied;
  };

  // Phase 3: Activities & Dual-Storage Recordings
  const listSessionActivities = async (
    actor: TActorContext,
    sessionId: string,
    search?: string
  ) => {
    await assertOrgMember(actor);
    return pamCeDAL.listSessionActivities(actor.org.id, sessionId, search);
  };

  const saveSessionRecording = async (
    actor: TActorContext,
    sessionId: string,
    input: {
      format: TPamRecordingFormat;
      content: string;
      durationMs?: number;
      preferredBackend?: TPamRecordingStorageBackend;
    }
  ) => {
    await assertOrgMember(actor);
    const session = await pamCeDAL.findSessionById(actor.org.id, sessionId);
    if (!session) throw new NotFoundError({ message: `PAM session '${sessionId}' not found.` });

    const recordingId = crypto.randomUUID();
    const cipherTextBlob = await encryptBuffer(actor.org.id, Buffer.from(input.content, "utf8"));
    const stored = await recordingStorage.save(
      { orgId: actor.org.id, sessionId, recordingId, cipherTextBlob },
      input.preferredBackend
    );

    const row = await pamCeDAL.createSessionRecording({
      id: recordingId,
      sessionId,
      orgId: actor.org.id,
      format: input.format,
      storageBackend: stored.storageBackend,
      encryptedBlob: stored.encryptedBlob,
      storageUri: stored.storageUri,
      sizeBytes: stored.sizeBytes,
      durationMs: input.durationMs ?? 0
    });
    return {
      id: row.id,
      sessionId: row.sessionId,
      format: row.format,
      storageBackend: row.storageBackend,
      storageUri: row.storageUri,
      sizeBytes: row.sizeBytes,
      durationMs: row.durationMs,
      createdAt: row.createdAt
    };
  };

  const getSessionRecording = async (actor: TActorContext, sessionId: string) => {
    await assertOrgMember(actor);
    const row = await pamCeDAL.findLatestSessionRecording(actor.org.id, sessionId);
    if (!row) {
      throw new NotFoundError({ message: `No recording found for session '${sessionId}'.` });
    }
    const cipherTextBlob = await recordingStorage.load(row);
    const plain = (await decryptBuffer(actor.org.id, cipherTextBlob)).toString("utf8");
    return {
      id: row.id,
      sessionId: row.sessionId,
      format: row.format,
      storageBackend: row.storageBackend,
      storageUri: row.storageUri,
      sizeBytes: row.sizeBytes,
      durationMs: row.durationMs,
      createdAt: row.createdAt,
      content: plain
    };
  };

  // Phase 4: Discovery
  const listDiscoverySources = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    const [sources, assets] = await Promise.all([
      pamCeDAL.listDiscoverySources(actor.org.id),
      pamCeDAL.listDiscoveredAssets(actor.org.id)
    ]);
    return { sources, assets };
  };

  const createDiscoverySource = async (
    actor: TActorContext,
    input: {
      name: string;
      provider: TPamDiscoverySourceRow["provider"];
      config: Record<string, unknown>;
    }
  ) => {
    await assertOrgAdmin(actor);
    return pamCeDAL.createDiscoverySource({
      orgId: actor.org.id,
      name: input.name.trim(),
      provider: input.provider,
      config: input.config
    });
  };

  const deleteDiscoverySource = async (actor: TActorContext, sourceId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteDiscoverySource(actor.org.id, sourceId);
    if (!deleted) {
      throw new NotFoundError({ message: `Discovery source '${sourceId}' not found.` });
    }
    return { deleted: true };
  };

  const scanDiscoverySource = async (actor: TActorContext, sourceId: string) => {
    await assertOrgAdmin(actor);
    const source = await pamCeDAL.findDiscoverySourceById(actor.org.id, sourceId);
    if (!source) {
      throw new NotFoundError({ message: `Discovery source '${sourceId}' not found.` });
    }

    const scanResult = await runDiscoveryConnectorScan(source.provider, source.config);
    const discovered = await Promise.all(
      scanResult.candidates.map((cand) =>
        pamCeDAL.upsertDiscoveredAsset({
          orgId: actor.org.id,
          sourceId: source.id,
          externalId: cand.externalId,
          name: cand.name,
          resourceType: cand.resourceType,
          host: cand.host,
          port: cand.port,
          metadata: cand.metadata
        })
      )
    );

    await pamCeDAL.updateDiscoverySourceScanned(actor.org.id, source.id);
    return { scannedCount: scanResult.scannedCount, discovered };
  };

  const importDiscoveredAsset = async (
    actor: TActorContext,
    assetId: string,
    opts?: { folderId?: string | null; database?: string }
  ) => {
    await assertOrgAdmin(actor);
    const asset = await pamCeDAL.findDiscoveredAssetById(actor.org.id, assetId);
    if (!asset) throw new NotFoundError({ message: `Discovered asset '${assetId}' not found.` });

    const existingResources = await pamCeDAL.listResources(actor.org.id);
    const hasNameConflict = existingResources.some((r) => r.name === asset.name);
    const resourceName = hasNameConflict ? `${asset.name}-${asset.id.slice(0, 6)}` : asset.name;

    const resource = await pamCeDAL.createResource({
      orgId: actor.org.id,
      folderId: opts?.folderId ?? null,
      name: resourceName,
      resourceType: asset.resourceType,
      host: asset.host,
      port: asset.port,
      connectionConfig: opts?.database ? { database: opts.database } : {}
    });
    const updatedAsset = await pamCeDAL.markDiscoveredAssetImported(
      actor.org.id,
      asset.id,
      resource.id
    );
    return { resource, asset: updatedAsset ?? asset };
  };

  // Phase 4: Device Posture Policies
  const listDevicePosturePolicies = async (actor: TActorContext) => {
    await assertOrgMember(actor);
    return pamCeDAL.listDevicePosturePolicies(actor.org.id);
  };

  const createDevicePosturePolicy = async (
    actor: TActorContext,
    input: { name: string; isActive?: boolean; rules: TPamDevicePostureRules }
  ) => {
    await assertOrgAdmin(actor);
    return pamCeDAL.createDevicePosturePolicy({
      orgId: actor.org.id,
      name: input.name.trim(),
      isActive: input.isActive ?? true,
      rules: input.rules
    });
  };

  const updateDevicePosturePolicy = async (
    actor: TActorContext,
    policyId: string,
    input: { name?: string; isActive?: boolean; rules?: TPamDevicePostureRules }
  ) => {
    await assertOrgAdmin(actor);
    const updated = await pamCeDAL.updateDevicePosturePolicy(actor.org.id, policyId, input);
    if (!updated) {
      throw new NotFoundError({ message: `Device posture policy '${policyId}' not found.` });
    }
    return updated;
  };

  const deleteDevicePosturePolicy = async (actor: TActorContext, policyId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await pamCeDAL.deleteDevicePosturePolicy(actor.org.id, policyId);
    if (!deleted) {
      throw new NotFoundError({ message: `Device posture policy '${policyId}' not found.` });
    }
    return { deleted: true };
  };

  // Phase 4: Audit Report Export
  const exportSessionsReport = async (actor: TActorContext, format: "json" | "csv" = "json") => {
    await assertOrgMember(actor);
    const sessions = await pamCeDAL.listSessions(actor.org.id, 1000);
    if (format === "csv") {
      return {
        format: "csv" as const,
        contentType: "text/csv; charset=utf-8",
        body: formatSessionsCsv(sessions)
      };
    }
    return {
      format: "json" as const,
      contentType: "application/json; charset=utf-8",
      sessions
    };
  };

  const resolveSessionTargetForWs = async (orgId: string, sessionId: string) => {
    const session = await pamCeDAL.findSessionById(orgId, sessionId);
    if (!session || session.status !== "active" || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({ message: "PAM session is not active." });
    }
    const account = await pamCeDAL.findAccountById(orgId, session.accountId);
    if (!account) throw new NotFoundError({ message: "PAM account not found." });
    const resource = await pamCeDAL.findResourceById(orgId, account.resourceId);
    if (!resource) throw new NotFoundError({ message: "PAM resource not found." });
    const credentials = await decryptCredentials(orgId, account.encryptedCredentials);
    return { session, account, resource, credentials };
  };

  const persistWsRecording = async (
    orgId: string,
    sessionId: string,
    format: TPamRecordingFormat,
    content: string,
    durationMs: number
  ) => {
    const recordingId = crypto.randomUUID();
    const cipherTextBlob = await encryptBuffer(orgId, Buffer.from(content, "utf8"));
    const stored = await recordingStorage.save({ orgId, sessionId, recordingId, cipherTextBlob });
    await pamCeDAL.createSessionRecording({
      id: recordingId,
      sessionId,
      orgId,
      format,
      storageBackend: stored.storageBackend,
      encryptedBlob: stored.encryptedBlob,
      storageUri: stored.storageUri,
      sizeBytes: stored.sizeBytes,
      durationMs
    });
  };

  const rotateDueAccountInternal = async (orgId: string, accountId: string) => {
    const account = await pamCeDAL.findAccountById(orgId, accountId);
    if (!account) return;
    const resource = await pamCeDAL.findResourceById(orgId, account.resourceId);
    if (!resource) return;
    const currentCreds = await decryptCredentials(orgId, account.encryptedCredentials);
    const newPassword = generateStrongPassword(28);
    await rotateTargetAccountPassword(resource, account.username, currentCreds, newPassword);
    const nextEncrypted = await encryptCredentials(orgId, {
      ...currentCreds,
      password: newPassword
    });
    const now = new Date();
    const intervalDays = account.rotationIntervalDays ?? 30;
    await pamCeDAL.updateAccount(orgId, account.id, {
      encryptedCredentials: nextEncrypted,
      lastRotatedAt: now,
      nextRotationAt: new Date(now.getTime() + intervalDays * 86_400_000)
    });
  };

  const getRecordingStorageSettings = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Settings });
    const row = await pamCeDAL.getRecordingSettings(actor.org.id);
    if (!row) {
      return {
        recordingStorageBackend: recordingStorage.getActiveBackend(),
        recordingRetentionDays: 90,
        s3Bucket: null,
        s3Region: null,
        s3Endpoint: null,
        s3ForcePathStyle: false,
        hasS3Credentials: false
      };
    }
    return {
      recordingStorageBackend: row.recordingStorageBackend,
      recordingRetentionDays: row.recordingRetentionDays,
      s3Bucket: row.s3Bucket ?? null,
      s3Region: row.s3Region ?? null,
      s3Endpoint: row.s3Endpoint ?? null,
      s3ForcePathStyle: Boolean(row.s3ForcePathStyle),
      hasS3Credentials: Boolean(row.encryptedS3Credentials)
    };
  };

  const upsertRecordingStorageSettings = async (
    actor: TActorContext,
    input: {
      recordingStorageBackend: "db" | "s3";
      recordingRetentionDays?: number;
      s3Bucket?: string | null;
      s3Region?: string | null;
      s3Endpoint?: string | null;
      s3ForcePathStyle?: boolean;
      s3AccessKeyId?: string;
      s3SecretAccessKey?: string;
    }
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings });
    if (input.recordingStorageBackend === "s3" && !input.s3Bucket?.trim()) {
      throw new BadRequestError({ message: "s3Bucket is required when recordingStorageBackend is 's3'." });
    }
    let encryptedS3Credentials: Buffer | undefined;
    if (input.s3AccessKeyId && input.s3SecretAccessKey) {
      const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
        type: KmsDataKey.Organization,
        orgId: actor.org.id
      });
      encryptedS3Credentials = encryptor({
        plainText: Buffer.from(
          JSON.stringify({
            accessKeyId: input.s3AccessKeyId,
            secretAccessKey: input.s3SecretAccessKey
          }),
          "utf8"
        )
      }).cipherTextBlob;
    }
    const saved = await pamCeDAL.upsertRecordingSettings(actor.org.id, {
      recordingStorageBackend: input.recordingStorageBackend,
      recordingRetentionDays: Math.max(1, Math.min(3650, input.recordingRetentionDays ?? 90)),
      s3Bucket: input.s3Bucket?.trim() || null,
      s3Region: input.s3Region?.trim() || null,
      s3Endpoint: input.s3Endpoint?.trim() || null,
      s3ForcePathStyle: Boolean(input.s3ForcePathStyle),
      ...(encryptedS3Credentials ? { encryptedS3Credentials } : {})
    });
    return {
      recordingStorageBackend: saved.recordingStorageBackend,
      recordingRetentionDays: saved.recordingRetentionDays,
      s3Bucket: saved.s3Bucket ?? null,
      s3Region: saved.s3Region ?? null,
      s3Endpoint: saved.s3Endpoint ?? null,
      s3ForcePathStyle: Boolean(saved.s3ForcePathStyle),
      hasS3Credentials: Boolean(saved.encryptedS3Credentials)
    };
  };

  const testRecordingStorageSettings = async (
    actor: TActorContext,
    input: { s3Endpoint?: string | null; s3Bucket?: string | null; s3Region?: string | null }
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings });
    if (!input.s3Bucket?.trim()) {
      return { ok: false, message: "S3 bucket name is required." };
    }
    const endpoint = input.s3Endpoint?.trim() || `https://s3.${input.s3Region || "us-east-1"}.amazonaws.com`;
    try {
      const resp = await fetch(endpoint, { method: "HEAD", signal: AbortSignal.timeout(4000) });
      return {
        ok: resp.status < 500,
        status: resp.status,
        message: `Endpoint reachable (HTTP ${resp.status}).`
      };
    } catch (err) {
      return {
        ok: false,
        message: err instanceof Error ? err.message : "Failed to reach S3 endpoint."
      };
    }
  };

  const listApprovalPolicies = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Settings });
    return pamCeDAL.listApprovalPolicies(actor.org.id);
  };

  const createApprovalPolicy = async (
    actor: TActorContext,
    input: {
      name: string;
      targetType?: "account" | "folder" | "resource";
      targetId: string;
      approverUserIds?: string[];
      approverGroupIds?: string[];
      approvalsRequired?: number;
      allowSelfApproval?: boolean;
      maxTtlMinutes?: number;
      isActive?: boolean;
    }
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings });
    return pamCeDAL.createApprovalPolicy({
      orgId: actor.org.id,
      name: input.name.trim(),
      targetType: input.targetType ?? "account",
      targetId: input.targetId,
      approverUserIds: input.approverUserIds ?? [],
      approverGroupIds: input.approverGroupIds ?? [],
      approvalsRequired: Math.max(1, input.approvalsRequired ?? 1),
      allowSelfApproval: Boolean(input.allowSelfApproval),
      maxTtlMinutes: Math.max(5, Math.min(1440, input.maxTtlMinutes ?? 120)),
      isActive: input.isActive ?? true
    });
  };

  const updateApprovalPolicy = async (
    actor: TActorContext,
    policyId: string,
    updates: Record<string, unknown>
  ) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings });
    const updated = await pamCeDAL.updateApprovalPolicy(actor.org.id, policyId, updates);
    if (!updated) throw new NotFoundError({ message: `PAM approval policy '${policyId}' not found.` });
    return updated;
  };

  const deleteApprovalPolicy = async (actor: TActorContext, policyId: string) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({ action: OrgPermissionActions.Edit, subject: OrgPermissionSubjects.Settings });
    const deleted = await pamCeDAL.deleteApprovalPolicy(actor.org.id, policyId);
    if (!deleted) throw new NotFoundError({ message: `PAM approval policy '${policyId}' not found.` });
    return { deleted: true };
  };

  const runSessionTtlEnforcer = async () => pamCeDAL.expireStaleSessions();
  const runApprovalExpirySweep = async () => pamCeDAL.expireStaleApprovalRequests();
  const runRecordingRetentionSweep = async () => pamCeDAL.pruneExpiredRecordings(90);

  const scheduler = createPamCeScheduler({
    pamCeDAL,
    rotateDueAccount: rotateDueAccountInternal
  });

  return {
    brokerRuntime,
    scheduler,
    resolveSessionTargetForWs,
    persistWsRecording,
    getActiveRecordingBackend: () => recordingStorage.getActiveBackend(),
    listFolders,
    createFolder,
    updateFolder,
    deleteFolder,
    listResources,
    getResource,
    createResource,
    updateResource,
    deleteResource,
    heartbeatResource,
    listAccounts,
    createAccount,
    updateAccount,
    deleteAccount,
    rotateAccount,
    listTemplates,
    createTemplate,
    updateTemplate,
    deleteTemplate,
    listAccessRequests,
    createAccessRequest,
    reviewAccessRequest,
    issueSessionTicket,
    consumeSessionTicket,
    listSessions,
    getSession,
    terminateSession,
    executeSessionSql,
    inspectSessionSchema,
    executeWebProxy,
    listSessionActivities,
    saveSessionRecording,
    getSessionRecording,
    listDiscoverySources,
    createDiscoverySource,
    deleteDiscoverySource,
    scanDiscoverySource,
    importDiscoveredAsset,
    listDevicePosturePolicies,
    createDevicePosturePolicy,
    updateDevicePosturePolicy,
    deleteDevicePosturePolicy,
    exportSessionsReport,
    getRecordingStorageSettings,
    upsertRecordingStorageSettings,
    testRecordingStorageSettings,
    listApprovalPolicies,
    createApprovalPolicy,
    updateApprovalPolicy,
    deleteApprovalPolicy,
    runSessionTtlEnforcer,
    runApprovalExpirySweep,
    runRecordingRetentionSweep
  };
};
