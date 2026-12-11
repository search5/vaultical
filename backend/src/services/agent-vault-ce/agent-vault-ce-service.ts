import crypto from "node:crypto";

import { TActorContext } from "@app/domains/lib/actor-context";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { TKeyStoreFactory } from "@app/keystore/keystore";
import { BadRequestError, ForbiddenRequestError, NotFoundError, RateLimitError } from "@app/lib/errors";

import { TAgentVaultCeDALFactory } from "./agent-vault-ce-dal";
import { computeRequestFingerprint } from "@app/services/agent-vault-ce-approval/agent-vault-ce-approval-fns";
import { TAvCeApprovalService } from "@app/services/agent-vault-ce-approval/agent-vault-ce-approval-service";

import {
  evaluateGuardrailHooks,
  extractSecretsForLeakMasking,
  formatAgentLogsCsv,
  generateAgentSessionToken,
  hashSessionToken,
  parseLlmUsageFromResponse,
  redactLeakedSecrets,
  validateTargetUrlSsrf
} from "./agent-vault-ce-fns";
import { guardedFetch } from "./agent-vault-ce-guarded-fetch";
import { decodeLogCursor, paginateLogRows } from "./agent-vault-ce-log-cursor";
import { evaluateMcpToolCalls, findBundleHostConflict, validateMcpCustomHeaders, validateMcpServerUrl } from "./agent-vault-ce-mcp-fns";
import { createAgentVaultCeScheduler } from "./agent-vault-ce-scheduler";
import {
  buildForwardHeaders,
  createSlidingWindowLimiter,
  isPathAllowed,
  readBodyWithLimit,
  sanitizeTargetForLog,
  signStandardWebhook,
  substituteTemplate,
  TTemplateSurface,
  validateWebhookHookUrl
} from "./agent-vault-ce-security-fns";
import {
  TAvAccessBundleRule,
  TAvAuthType,
  TAvMcpTransport,
  TAvServiceType,
  TAvCredentialPayload,
  TAvCredentialPublic,
  TAvCredentialRow,
  TAvHookStage,
  TAvHookType
} from "./agent-vault-ce-types";

const OAUTH_STATE_PREFIX = "ce:av:oauth:state:";

const UPSTREAM_TIMEOUT_MS = 30_000;
const MAX_UPSTREAM_RESPONSE_BYTES = 10 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES = 1024 * 1024;
const HOOK_TIMEOUT_MS = 3_000;
const SESSION_LOG_RETENTION_DAYS = 30;
const HOOK_MAX_REQUEST_BYTES = 1024 * 1024;
const HOOK_MAX_RESPONSE_BYTES = 64 * 1024;
const AUTH_FAILURE_MAX = 50;
const AUTH_FAILURE_WINDOW_MS = 5 * 60_000;
const SESSION_MAX_PER_MINUTE = 600;
const SESSION_MAX_CONCURRENT = 20;

type TAgentVaultCeServiceDeps = {
  agentVaultCeDAL: TAgentVaultCeDALFactory;
  kmsDataKeyService: Pick<
    TKmsDataKeyService,
    "createCipherPairWithDataKey"
  >;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  keyStore: TKeyStoreFactory;
  avApproval: Pick<TAvCeApprovalService, "requestApproval" | "consumeGrant" | "getRequestStatus">;
  describeActor: (actorType: string, actorId: string) => Promise<{ name: string; email: string }>;
};

const toPublicCredential = (row: TAvCredentialRow): TAvCredentialPublic => {
  const { encryptedPayload, ...rest } = row;
  return {
    ...rest,
    hasCredentials: encryptedPayload.length > 0
  };
};

const getActorUserId = (actor: TActorContext): string => {
  if (actor.principal.type === "user") return actor.principal.id;
  return actor.principal.id;
};

export type TAgentVaultCeServiceFactory = ReturnType<typeof agentVaultCeServiceFactory>;

export const agentVaultCeServiceFactory = ({
  agentVaultCeDAL,
  kmsDataKeyService,
  orgPermissionService,
  keyStore,
  avApproval,
  describeActor
}: TAgentVaultCeServiceDeps) => {
  const assertOrgMember = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (
      !permission.can({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Settings }) &&
      !permission.can({ action: OrgPermissionActions.Read, subject: OrgPermissionSubjects.Member })
    ) {
      throw new ForbiddenRequestError({ message: "Organization membership required." });
    }
  };

  const assertOrgAdmin = async (actor: TActorContext) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    permission.assert({
      action: OrgPermissionActions.Edit,
      subject: OrgPermissionSubjects.Settings
    });
  };

  const encryptJson = async (orgId: string, obj: unknown): Promise<Buffer> => {
    const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.Organization,
      orgId
    });
    const { cipherTextBlob } = encryptor({ plainText: Buffer.from(JSON.stringify(obj), "utf8") });
    return cipherTextBlob;
  };

  const decryptJson = async <T>(orgId: string, blob: Buffer): Promise<T> => {
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      type: KmsDataKey.Organization,
      orgId
    });
    const plain = decryptor({ cipherTextBlob: blob });
    return JSON.parse(plain.toString("utf8")) as T;
  };

  // Phase 1: Credentials & Personal Values
  const listCredentials = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    const rows = await agentVaultCeDAL.listCredentials(projectId);
    return rows.map(toPublicCredential);
  };

  const resolveServiceInput = (input: {
    serviceType?: TAvServiceType;
    transport?: TAvMcpTransport | null;
    allowedTools?: string[] | null;
    baseUrl?: string | null;
    authType: TAvAuthType;
    payload?: TAvCredentialPayload;
  }) => {
    const serviceType = input.serviceType ?? "http";
    if (serviceType === "http") {
      if (input.allowedTools?.length || input.transport) {
        throw new BadRequestError({ message: "Allowed tools and transport apply only to MCP server services." });
      }
      return { serviceType, transport: null, allowedTools: null, derivedHosts: null, derivedMethods: null };
    }
    if (!input.transport) throw new BadRequestError({ message: "An MCP server service needs a transport." });
    const url = validateMcpServerUrl(input.baseUrl ?? "");
    if (!url.ok) throw new BadRequestError({ message: url.reason });
    if (input.payload?.customHeaders) {
      const credentialHeader =
        input.payload.headerName ?? (input.authType === "bearer_token" ? "Authorization" : "X-API-Key");
      const headers = validateMcpCustomHeaders(input.payload.customHeaders, credentialHeader);
      if (!headers.ok) throw new BadRequestError({ message: headers.reason });
    }
    return {
      serviceType,
      transport: input.transport,
      allowedTools: input.allowedTools?.length ? input.allowedTools : null,
      derivedHosts: [url.host],
      derivedMethods: ["POST", "GET", "DELETE"]
    };
  };

  const createCredential = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name: string;
      slug: string;
      authType: TAvAuthType;
      payload: TAvCredentialPayload;
      baseUrl?: string | null;
      allowedHosts?: string[];
      allowedMethods?: string[];
      allowedPathPatterns?: string[];
      allowPrivateNetwork?: boolean;
      serviceType?: TAvServiceType;
      transport?: TAvMcpTransport | null;
      allowedTools?: string[] | null;
    }
  ) => {
    await assertOrgAdmin(actor);
    const resolved = resolveServiceInput(input);
    const encryptedPayload = await encryptJson(actor.org.id, input.payload);
    const created = await agentVaultCeDAL.createCredential({
      projectId,
      orgId: actor.org.id,
      name: input.name.trim(),
      slug: input.slug.trim().toLowerCase(),
      authType: input.authType,
      encryptedPayload,
      baseUrl: input.baseUrl?.trim() || null,
      allowedHosts: input.allowedHosts ?? resolved.derivedHosts ?? [],
      allowedMethods: input.allowedMethods ?? resolved.derivedMethods ?? ["GET", "POST"],
      allowedPathPatterns: input.allowedPathPatterns ?? ["/*"],
      allowPrivateNetwork: input.allowPrivateNetwork ?? false,
      serviceType: resolved.serviceType,
      transport: resolved.transport,
      allowedTools: resolved.allowedTools
    });
    return toPublicCredential(created);
  };

  const updateCredential = async (
    actor: TActorContext,
    projectId: string,
    credentialId: string,
    input: {
      name?: string;
      authType?: TAvAuthType;
      payload?: TAvCredentialPayload;
      baseUrl?: string | null;
      allowedHosts?: string[];
      allowedMethods?: string[];
      allowedPathPatterns?: string[];
      allowPrivateNetwork?: boolean;
      transport?: TAvMcpTransport | null;
      allowedTools?: string[] | null;
    }
  ) => {
    await assertOrgAdmin(actor);
    const existing = await agentVaultCeDAL.findCredentialById(projectId, credentialId);
    if (!existing) throw new NotFoundError({ message: `Credential '${credentialId}' not found.` });
    const resolved = resolveServiceInput({
      serviceType: existing.serviceType,
      transport: input.transport === undefined ? existing.transport : input.transport,
      allowedTools: input.allowedTools === undefined ? existing.allowedTools : input.allowedTools,
      baseUrl: input.baseUrl === undefined ? existing.baseUrl : input.baseUrl,
      authType: input.authType ?? existing.authType,
      payload: input.payload
    });
    const encryptedPayload = input.payload
      ? await encryptJson(actor.org.id, input.payload)
      : undefined;
    const updated = await agentVaultCeDAL.updateCredential(projectId, credentialId, {
      ...input,
      transport: resolved.transport,
      allowedTools: resolved.allowedTools,
      encryptedPayload
    });
    if (!updated) throw new NotFoundError({ message: `Credential '${credentialId}' not found.` });
    return toPublicCredential(updated);
  };

  const deleteCredential = async (
    actor: TActorContext,
    projectId: string,
    credentialId: string
  ) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteCredential(projectId, credentialId);
    if (!deleted) throw new NotFoundError({ message: `Credential '${credentialId}' not found.` });
    return { deleted: true };
  };

  const upsertPersonalValue = async (
    actor: TActorContext,
    projectId: string,
    credentialId: string,
    payload: TAvCredentialPayload
  ) => {
    await assertOrgMember(actor);
    const cred = await agentVaultCeDAL.findCredentialById(projectId, credentialId);
    if (!cred) throw new NotFoundError({ message: `Credential '${credentialId}' not found.` });
    const encrypted = await encryptJson(actor.org.id, payload);
    await agentVaultCeDAL.upsertPersonalValue(credentialId, getActorUserId(actor), encrypted);
    return { saved: true };
  };

  const deletePersonalValue = async (
    actor: TActorContext,
    projectId: string,
    credentialId: string
  ) => {
    await assertOrgMember(actor);
    const cred = await agentVaultCeDAL.findCredentialById(projectId, credentialId);
    if (!cred) throw new NotFoundError({ message: `Credential '${credentialId}' not found.` });
    await agentVaultCeDAL.deletePersonalValue(credentialId, getActorUserId(actor));
    return { deleted: true };
  };

  // Phase 1: Agent Sessions
  const listSessions = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listSessions(projectId);
  };

  const createSession = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name?: string;
      bundleIds?: string[];
      delegationId?: string | null;
      ttlMinutes?: number;
    }
  ) => {
    await assertOrgMember(actor);
    const ttlMinutes = Math.min(Math.max(1, input.ttlMinutes ?? 60), 10080);
    const { rawToken, tokenPrefix, tokenHash } = generateAgentSessionToken();
    const session = await agentVaultCeDAL.createSession({
      projectId,
      orgId: actor.org.id,
      name: input.name?.trim() || "Agent Session",
      actorType: actor.principal.type,
      actorId: getActorUserId(actor),
      tokenPrefix,
      tokenHash,
      bundleIds: input.bundleIds ?? [],
      delegationId: input.delegationId ?? null,
      expiresAt: new Date(Date.now() + ttlMinutes * 60_000)
    });
    return { session, token: rawToken };
  };

  const revokeSession = async (actor: TActorContext, projectId: string, sessionId: string) => {
    await assertOrgMember(actor);
    const revoked = await agentVaultCeDAL.revokeSession(projectId, sessionId);
    if (!revoked) throw new NotFoundError({ message: `Session '${sessionId}' not found.` });
    return { revoked: true };
  };

  // Phase 2: Access Bundles, Delegations, OAuth, Variables, Proxy CA
  const listAccessBundles = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listAccessBundles(projectId);
  };

  const assertNoBundleHostConflict = async (projectId: string, rules: TAvAccessBundleRule[]) => {
    const ids = new Set(rules.map((rule) => rule.credentialId));
    const credentials = (await agentVaultCeDAL.listCredentials(projectId)).filter((cred) => ids.has(cred.id));
    const conflict = findBundleHostConflict(credentials);
    if (conflict) {
      throw new BadRequestError({
        message: `The services '${conflict.names[0]}' and '${conflict.names[1]}' both cover the host '${conflict.host}'. A bundle can hold only one service per host when one of them is an MCP server.`
      });
    }
  };

  const createAccessBundle = async (
    actor: TActorContext,
    projectId: string,
    input: { name: string; description?: string | null; rules: TAvAccessBundleRule[] }
  ) => {
    await assertOrgAdmin(actor);
    await assertNoBundleHostConflict(projectId, input.rules);
    return agentVaultCeDAL.createAccessBundle({
      projectId,
      name: input.name.trim(),
      description: input.description?.trim() || null,
      rules: input.rules
    });
  };

  const updateAccessBundle = async (
    actor: TActorContext,
    projectId: string,
    bundleId: string,
    input: { name?: string; description?: string | null; rules?: TAvAccessBundleRule[] }
  ) => {
    await assertOrgAdmin(actor);
    if (input.rules) await assertNoBundleHostConflict(projectId, input.rules);
    const updated = await agentVaultCeDAL.updateAccessBundle(projectId, bundleId, input);
    if (!updated) throw new NotFoundError({ message: `Access bundle '${bundleId}' not found.` });
    return updated;
  };

  const deleteAccessBundle = async (actor: TActorContext, projectId: string, bundleId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteAccessBundle(projectId, bundleId);
    if (!deleted) throw new NotFoundError({ message: `Access bundle '${bundleId}' not found.` });
    return { deleted: true };
  };

  const listDelegations = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listDelegations(projectId);
  };

  const createDelegation = async (
    actor: TActorContext,
    projectId: string,
    input: {
      delegateeName: string;
      bundleId?: string | null;
      maxCalls?: number | null;
      ttlMinutes?: number;
    }
  ) => {
    await assertOrgMember(actor);
    const ttlMinutes = Math.min(Math.max(1, input.ttlMinutes ?? 60), 10080);
    return agentVaultCeDAL.createDelegation({
      projectId,
      delegatorUserId: getActorUserId(actor),
      delegateeName: input.delegateeName.trim(),
      bundleId: input.bundleId ?? null,
      maxCalls: input.maxCalls ?? null,
      expiresAt: new Date(Date.now() + ttlMinutes * 60_000)
    });
  };

  const revokeDelegation = async (
    actor: TActorContext,
    projectId: string,
    delegationId: string
  ) => {
    await assertOrgMember(actor);
    const revoked = await agentVaultCeDAL.revokeDelegation(projectId, delegationId);
    if (!revoked) throw new NotFoundError({ message: `Delegation '${delegationId}' not found.` });
    return { revoked: true };
  };

  const listOAuthConnections = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    const rows = await agentVaultCeDAL.listOAuthConnections(projectId);
    return rows.map(({ encryptedClientSecret: _secret, ...rest }) => rest);
  };

  const createOAuthConnection = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name: string;
      provider: string;
      clientId: string;
      clientSecret: string;
      authorizeUrl: string;
      tokenUrl: string;
      scopes?: string;
      credentialId?: string | null;
    }
  ) => {
    await assertOrgAdmin(actor);
    const encryptedClientSecret = await encryptJson(actor.org.id, {
      clientSecret: input.clientSecret
    });
    const created = await agentVaultCeDAL.createOAuthConnection({
      projectId,
      orgId: actor.org.id,
      name: input.name.trim(),
      provider: input.provider.trim().toLowerCase(),
      clientId: input.clientId.trim(),
      encryptedClientSecret,
      authorizeUrl: input.authorizeUrl.trim(),
      tokenUrl: input.tokenUrl.trim(),
      scopes: input.scopes?.trim() || "",
      credentialId: input.credentialId ?? null
    });
    const { encryptedClientSecret: _secret, ...pub } = created;
    return pub;
  };

  const deleteOAuthConnection = async (
    actor: TActorContext,
    projectId: string,
    connectionId: string
  ) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteOAuthConnection(projectId, connectionId);
    if (!deleted) {
      throw new NotFoundError({ message: `OAuth connection '${connectionId}' not found.` });
    }
    return { deleted: true };
  };

  const buildOAuthAuthorizeUrl = async (
    actor: TActorContext,
    projectId: string,
    connectionId: string,
    redirectUri: string
  ) => {
    await assertOrgMember(actor);
    const conn = await agentVaultCeDAL.findOAuthConnectionById(connectionId);
    if (!conn || conn.projectId !== projectId) {
      throw new NotFoundError({ message: `OAuth connection '${connectionId}' not found.` });
    }
    const state = crypto.randomBytes(20).toString("hex");
    await keyStore.setItemWithExpiry(
      `${OAUTH_STATE_PREFIX}${state}`,
      600,
      JSON.stringify({
        connectionId: conn.id,
        userId: getActorUserId(actor),
        orgId: actor.org.id,
        redirectUri
      })
    );
    const url = new URL(conn.authorizeUrl);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", conn.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    if (conn.scopes) url.searchParams.set("scope", conn.scopes);
    url.searchParams.set("state", state);
    return { authorizeUrl: url.toString(), state };
  };

  const handleOAuthCallback = async (code: string, state: string) => {
    const raw = await keyStore.getItemPrimary(`${OAUTH_STATE_PREFIX}${state}`);
    await keyStore.deleteItem(`${OAUTH_STATE_PREFIX}${state}`);
    if (!raw) throw new BadRequestError({ message: "Invalid or expired OAuth state." });
    const ctx = JSON.parse(raw) as {
      connectionId: string;
      userId: string;
      orgId: string;
      redirectUri: string;
    };
    const conn = await agentVaultCeDAL.findOAuthConnectionById(ctx.connectionId);
    if (!conn) throw new NotFoundError({ message: "OAuth connection no longer exists." });

    const { clientSecret } = await decryptJson<{ clientSecret: string }>(
      conn.orgId,
      conn.encryptedClientSecret
    );
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: ctx.redirectUri,
      client_id: conn.clientId,
      client_secret: clientSecret
    });
    const exchanged = await postTokenRequest(conn.tokenUrl, body);
    const tokenJson = exchanged.json;
    if (!exchanged.ok || !tokenJson.access_token) {
      throw new BadRequestError({ message: "OAuth token exchange failed." });
    }
    const expiresAt = tokenJson.expires_in
      ? new Date(Date.now() + tokenJson.expires_in * 1000)
      : null;
    const encryptedTokens = await encryptJson(conn.orgId, {
      accessToken: tokenJson.access_token,
      refreshToken: tokenJson.refresh_token || null
    });
    await agentVaultCeDAL.upsertOAuthUserToken({
      connectionId: conn.id,
      userId: ctx.userId,
      encryptedTokens,
      expiresAt
    });
    return { connected: true, connectionId: conn.id };
  };

  const inflightTokenRequests = new Map<string, Promise<unknown>>();
  const singleflight = <T>(key: string, run: () => Promise<T>): Promise<T> => {
    const existing = inflightTokenRequests.get(key);
    if (existing) return existing as Promise<T>;
    const promise = run().finally(() => inflightTokenRequests.delete(key));
    inflightTokenRequests.set(key, promise);
    return promise;
  };

  const postTokenRequest = async (tokenUrl: string, params: URLSearchParams) => {
    try {
      const resp = await guardedFetch(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: params.toString(),
        allowPrivateNetwork: false,
        timeoutMs: 10_000,
        maxResponseBytes: 64 * 1024
      });
      return {
        ok: resp.status >= 200 && resp.status < 300,
        json: JSON.parse(resp.text) as { access_token?: string; refresh_token?: string; expires_in?: number }
      };
    } catch {
      return { ok: false, json: {} as { access_token?: string; refresh_token?: string; expires_in?: number } };
    }
  };

  const fetchClientCredentialsToken = (
    credentialId: string,
    input: { tokenUrl: string; clientId: string; clientSecret: string }
  ) =>
    singleflight(`cc:${credentialId}`, async () => {
      const res = await postTokenRequest(
        input.tokenUrl,
        new URLSearchParams({
          grant_type: "client_credentials",
          client_id: input.clientId,
          client_secret: input.clientSecret
        })
      );
      return res.ok ? res.json.access_token : undefined;
    });

  const refreshOAuthUserTokenInternal = (connectionId: string, userId: string) =>
    singleflight(`refresh:${connectionId}:${userId}`, () => refreshOAuthUserTokenUnshared(connectionId, userId));

  const refreshOAuthUserTokenUnshared = async (connectionId: string, userId: string) => {
    const conn = await agentVaultCeDAL.findOAuthConnectionById(connectionId);
    if (!conn) return;
    const existing = await agentVaultCeDAL.findOAuthUserToken(connectionId, userId);
    if (!existing) return;
    const tokens = await decryptJson<{ accessToken: string; refreshToken?: string | null }>(
      conn.orgId,
      existing.encryptedTokens
    );
    if (!tokens.refreshToken) return;
    const { clientSecret } = await decryptJson<{ clientSecret: string }>(
      conn.orgId,
      conn.encryptedClientSecret
    );
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: tokens.refreshToken,
      client_id: conn.clientId,
      client_secret: clientSecret
    });
    const refreshed = await postTokenRequest(conn.tokenUrl, body);
    if (!refreshed.ok) return;
    const next = refreshed.json;
    if (!next.access_token) return;
    const encryptedTokens = await encryptJson(conn.orgId, {
      accessToken: next.access_token,
      refreshToken: next.refresh_token || tokens.refreshToken
    });
    await agentVaultCeDAL.upsertOAuthUserToken({
      connectionId,
      userId,
      encryptedTokens,
      expiresAt: next.expires_in ? new Date(Date.now() + next.expires_in * 1000) : null
    });
  };

  const listVariables = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listVariables(projectId);
  };

  const upsertVariable = async (
    actor: TActorContext,
    projectId: string,
    input: { key: string; value: string; description?: string | null }
  ) => {
    await assertOrgAdmin(actor);
    return agentVaultCeDAL.upsertVariable({
      projectId,
      key: input.key.trim(),
      value: input.value,
      description: input.description?.trim() || null
    });
  };

  const deleteVariable = async (actor: TActorContext, projectId: string, variableId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteVariable(projectId, variableId);
    if (!deleted) throw new NotFoundError({ message: `Variable '${variableId}' not found.` });
    return { deleted: true };
  };

  const getProxyCa = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    const ca = await agentVaultCeDAL.findLatestProxyCa(projectId);
    if (!ca) return null;
    const { encryptedPrivateKey: _pk, ...pub } = ca;
    return pub;
  };

  const generateProxyCa = async (
    actor: TActorContext,
    projectId: string,
    commonName?: string
  ) => {
    await assertOrgAdmin(actor);
    const cn = commonName?.trim() || `Infisical CE Agent Vault Proxy CA (${projectId.slice(0, 8)})`;
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" }
    });
    const encryptedPrivateKey = await encryptJson(actor.org.id, { privateKey });
    const expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
    const created = await agentVaultCeDAL.createProxyCa({
      projectId,
      orgId: actor.org.id,
      commonName: cn,
      certificatePem: publicKey,
      encryptedPrivateKey,
      expiresAt
    });
    const { encryptedPrivateKey: _pk, ...pub } = created;
    return pub;
  };

  // Phase 3: Skills, Hooks, Session Logs
  const listSkills = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listSkills(projectId);
  };

  const createSkill = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name: string;
      credentialId?: string | null;
      method?: string;
      pathTemplate?: string;
      inputSchema?: Record<string, unknown>;
      riskLevel?: "low" | "medium" | "high";
      requireApproval?: boolean;
    }
  ) => {
    await assertOrgAdmin(actor);
    return agentVaultCeDAL.createSkill({
      projectId,
      name: input.name.trim(),
      credentialId: input.credentialId ?? null,
      method: (input.method || "GET").toUpperCase(),
      pathTemplate: input.pathTemplate || "/",
      inputSchema: input.inputSchema ?? {},
      riskLevel: input.riskLevel ?? "low",
      requireApproval: input.requireApproval ?? false
    });
  };

  const updateSkill = async (
    actor: TActorContext,
    projectId: string,
    skillId: string,
    input: Partial<{
      name: string;
      credentialId: string | null;
      method: string;
      pathTemplate: string;
      inputSchema: Record<string, unknown>;
      riskLevel: "low" | "medium" | "high";
      requireApproval: boolean;
    }>
  ) => {
    await assertOrgAdmin(actor);
    const updated = await agentVaultCeDAL.updateSkill(projectId, skillId, {
      ...input,
      name: input.name?.trim(),
      method: input.method?.toUpperCase()
    });
    if (!updated) throw new NotFoundError({ message: `Skill '${skillId}' not found.` });
    return updated;
  };

  const deleteSkill = async (actor: TActorContext, projectId: string, skillId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteSkill(projectId, skillId);
    if (!deleted) throw new NotFoundError({ message: `Skill '${skillId}' not found.` });
    return { deleted: true };
  };

  const sealHookConfig = async (orgId: string, config: Record<string, unknown>) => {
    const { signingSecret, ...rest } = config;
    if (typeof signingSecret !== "string" || !signingSecret) return rest;
    const sealed = await encryptJson(orgId, { signingSecret });
    return { ...rest, encryptedSigningSecret: sealed.toString("base64") };
  };

  const toPublicHook = <T extends { config: Record<string, unknown> }>(hook: T): T => {
    const { signingSecret, encryptedSigningSecret, ...rest } = hook.config;
    return { ...hook, config: { ...rest, hasSigningSecret: Boolean(signingSecret || encryptedSigningSecret) } };
  };

  const readHookSigningSecret = async (orgId: string, config: Record<string, unknown>) => {
    if (typeof config.encryptedSigningSecret === "string" && config.encryptedSigningSecret) {
      const { signingSecret } = await decryptJson<{ signingSecret: string }>(
        orgId,
        Buffer.from(config.encryptedSigningSecret, "base64")
      );
      return signingSecret;
    }
    return typeof config.signingSecret === "string" ? config.signingSecret : "";
  };

  const listHooks = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return (await agentVaultCeDAL.listHooks(projectId)).map(toPublicHook);
  };

  const createHook = async (
    actor: TActorContext,
    projectId: string,
    input: {
      name: string;
      stage: TAvHookStage;
      hookType: TAvHookType;
      config?: Record<string, unknown>;
      isActive?: boolean;
      priority?: number;
    }
  ) => {
    await assertOrgAdmin(actor);
    const created = await agentVaultCeDAL.createHook({
      projectId,
      name: input.name.trim(),
      stage: input.stage,
      hookType: input.hookType,
      config: await sealHookConfig(actor.org.id, input.config ?? {}),
      isActive: input.isActive ?? true,
      priority: input.priority ?? 100
    });
    return toPublicHook(created);
  };

  const updateHook = async (
    actor: TActorContext,
    projectId: string,
    hookId: string,
    input: Partial<{
      name: string;
      stage: TAvHookStage;
      hookType: TAvHookType;
      config: Record<string, unknown>;
      isActive: boolean;
      priority: number;
    }>
  ) => {
    await assertOrgAdmin(actor);
    let config: Record<string, unknown> | undefined;
    if (input.config) {
      config = await sealHookConfig(actor.org.id, input.config);
      if (!config.encryptedSigningSecret && !("signingSecret" in input.config)) {
        const existing = (await agentVaultCeDAL.listHooks(projectId)).find((hook) => hook.id === hookId);
        if (existing?.config.encryptedSigningSecret) {
          config = { ...config, encryptedSigningSecret: existing.config.encryptedSigningSecret };
        }
      }
    }
    const updated = await agentVaultCeDAL.updateHook(projectId, hookId, {
      ...input,
      ...(config ? { config } : {}),
      name: input.name?.trim()
    });
    if (!updated) throw new NotFoundError({ message: `Hook '${hookId}' not found.` });
    return toPublicHook(updated);
  };

  const deleteHook = async (actor: TActorContext, projectId: string, hookId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteHook(projectId, hookId);
    if (!deleted) throw new NotFoundError({ message: `Hook '${hookId}' not found.` });
    return { deleted: true };
  };

  const listSessionLogs = async (
    actor: TActorContext,
    projectId: string,
    page: { limit?: number; cursor?: string } = {}
  ) => {
    await assertOrgMember(actor);
    const limit = Math.min(Math.max(page.limit ?? 200, 1), 500);
    const rows = await agentVaultCeDAL.listSessionLogsPage(projectId, {
      limit,
      after: page.cursor ? decodeLogCursor(page.cursor) : undefined
    });
    const { items, nextCursor } = paginateLogRows(rows, limit);
    return { logs: items, nextCursor };
  };

  const exportSessionLogs = async (
    actor: TActorContext,
    projectId: string,
    format: "json" | "csv"
  ) => {
    await assertOrgMember(actor);
    const logs = await agentVaultCeDAL.listSessionLogs(projectId, 1000);
    if (format === "csv") {
      return { contentType: "text/csv; charset=utf-8", body: formatAgentLogsCsv(logs), logs };
    }
    return { contentType: "application/json", body: JSON.stringify({ logs }), logs };
  };

  // Phase 4: Quotas & Usage Metering
  const listQuotas = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    return agentVaultCeDAL.listQuotas(projectId);
  };

  const upsertQuota = async (
    actor: TActorContext,
    projectId: string,
    input: {
      scopeType?: "project" | "session" | "bundle";
      scopeId?: string;
      rpmLimit?: number | null;
      dailyRequestLimit?: number | null;
      monthlyTokenLimit?: number | null;
      monthlyCostCentsLimit?: number | null;
    }
  ) => {
    await assertOrgAdmin(actor);
    return agentVaultCeDAL.upsertQuota({
      projectId,
      scopeType: input.scopeType ?? "project",
      scopeId: input.scopeId || projectId,
      rpmLimit: input.rpmLimit ?? null,
      dailyRequestLimit: input.dailyRequestLimit ?? null,
      monthlyTokenLimit: input.monthlyTokenLimit ?? null,
      monthlyCostCentsLimit: input.monthlyCostCentsLimit ?? null
    });
  };

  const deleteQuota = async (actor: TActorContext, projectId: string, quotaId: string) => {
    await assertOrgAdmin(actor);
    const deleted = await agentVaultCeDAL.deleteQuota(projectId, quotaId);
    if (!deleted) throw new NotFoundError({ message: `Quota '${quotaId}' not found.` });
    return { deleted: true };
  };

  const getUsageSummary = async (actor: TActorContext, projectId: string, days = 30) => {
    await assertOrgMember(actor);
    const since = new Date(Date.now() - Math.min(Math.max(1, days), 365) * 86_400_000);
    const records = await agentVaultCeDAL.listUsageRecordsSince(projectId, since);
    let totalRequests = 0;
    let totalPromptTokens = 0;
    let totalCompletionTokens = 0;
    let totalTokens = 0;
    let estimatedCostMicroUsd = 0;
    const byModel: Record<string, { requests: number; totalTokens: number; costMicroUsd: number }> =
      {};
    const byDay: Record<string, { requests: number; totalTokens: number; costMicroUsd: number }> =
      {};
    const byCredential: Record<
      string,
      { requests: number; totalTokens: number; costMicroUsd: number }
    > = {};

    for (const rec of records) {
      totalRequests += 1;
      totalPromptTokens += Number(rec.promptTokens || 0);
      totalCompletionTokens += Number(rec.completionTokens || 0);
      totalTokens += Number(rec.totalTokens || 0);
      estimatedCostMicroUsd += Number(rec.estimatedCostMicroUsd || 0);
      const key = rec.model || rec.provider || "http";
      const cur = byModel[key] ?? { requests: 0, totalTokens: 0, costMicroUsd: 0 };
      cur.requests += 1;
      cur.totalTokens += Number(rec.totalTokens || 0);
      cur.costMicroUsd += Number(rec.estimatedCostMicroUsd || 0);
      byModel[key] = cur;

      const dayKey = new Date(rec.createdAt).toISOString().slice(0, 10);
      const dayCur = byDay[dayKey] ?? { requests: 0, totalTokens: 0, costMicroUsd: 0 };
      dayCur.requests += 1;
      dayCur.totalTokens += Number(rec.totalTokens || 0);
      dayCur.costMicroUsd += Number(rec.estimatedCostMicroUsd || 0);
      byDay[dayKey] = dayCur;

      const credKey = rec.credentialId || "unscoped";
      const credCur = byCredential[credKey] ?? { requests: 0, totalTokens: 0, costMicroUsd: 0 };
      credCur.requests += 1;
      credCur.totalTokens += Number(rec.totalTokens || 0);
      credCur.costMicroUsd += Number(rec.estimatedCostMicroUsd || 0);
      byCredential[credKey] = credCur;
    }

    return {
      days,
      totalRequests,
      totalPromptTokens,
      totalCompletionTokens,
      totalTokens,
      estimatedCostUsd: Number((estimatedCostMicroUsd / 1_000_000).toFixed(6)),
      byModel,
      byDay,
      byCredential
    };
  };

  const authFailureLimiter = createSlidingWindowLimiter({ max: AUTH_FAILURE_MAX, windowMs: AUTH_FAILURE_WINDOW_MS });
  const sessionRateLimiter = createSlidingWindowLimiter({ max: SESSION_MAX_PER_MINUTE, windowMs: 60_000 });
  const inFlightBySession = new Map<string, number>();

  const executeBrokeredRequest = async (opts: {
    sessionToken: string;
    credentialSlug: string;
    method: string;
    targetUrl?: string;
    path?: string;
    headers?: Record<string, string>;
    body?: string;
    clientIp?: string;
    approvalId?: string;
  }) => {
    const session = await agentVaultCeDAL.findSessionByTokenHash(
      hashSessionToken(opts.sessionToken)
    );
    if (!session || session.revokedAt || new Date(session.expiresAt).getTime() <= Date.now()) {
      const failure = authFailureLimiter.hit(opts.clientIp ?? "unknown");
      if (!failure.allowed) {
        throw new RateLimitError({
          message: "Too many invalid Agent Vault session tokens from this address. Try again later.",
          retryAfterSeconds: failure.retryAfterSeconds
        });
      }
      throw new ForbiddenRequestError({ message: "Invalid, expired, or revoked Agent Vault session token." });
    }

    const bucket = sessionRateLimiter.hit(`${session.actorId}:${session.projectId}`);
    if (!bucket.allowed) {
      throw new RateLimitError({
        message: `This session exceeded ${SESSION_MAX_PER_MINUTE} requests per minute.`,
        retryAfterSeconds: bucket.retryAfterSeconds
      });
    }
    const active = inFlightBySession.get(session.id) ?? 0;
    if (active >= SESSION_MAX_CONCURRENT) {
      throw new RateLimitError({
        message: `This session already has ${SESSION_MAX_CONCURRENT} requests in flight.`,
        retryAfterSeconds: 1
      });
    }
    inFlightBySession.set(session.id, active + 1);
    try {
      return await runBrokeredRequest(session, opts);
    } finally {
      const remaining = (inFlightBySession.get(session.id) ?? 1) - 1;
      if (remaining <= 0) inFlightBySession.delete(session.id);
      else inFlightBySession.set(session.id, remaining);
    }
  };

  const getApprovalStatus = async (sessionToken: string, requestId: string) => {
    const session = await agentVaultCeDAL.findSessionByTokenHash(hashSessionToken(sessionToken));
    if (!session || session.revokedAt || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({ message: "Invalid, expired, or revoked Agent Vault session token." });
    }
    const result = await avApproval.getRequestStatus({ projectId: session.projectId, requestId });
    if (!result) throw new NotFoundError({ message: `Approval request '${requestId}' not found.` });
    return result;
  };

  // Core Broker Execution Pipeline (Phase 1-4 unified)
  const runBrokeredRequest = async (
    session: NonNullable<Awaited<ReturnType<typeof agentVaultCeDAL.findSessionByTokenHash>>>,
    opts: {
      credentialSlug: string;
      method: string;
      targetUrl?: string;
      path?: string;
      headers?: Record<string, string>;
      body?: string;
      approvalId?: string;
    }
  ) => {
    const started = Date.now();

    const cred = await agentVaultCeDAL.findCredentialBySlug(session.projectId, opts.credentialSlug);
    if (!cred) {
      throw new NotFoundError({
        message: `Agent Vault credential '${opts.credentialSlug}' not found.`
      });
    }

    // Resolve final target URL
    let resolvedUrl = opts.targetUrl?.trim() || "";
    if (!resolvedUrl && cred.baseUrl) {
      const cleanBase = cred.baseUrl.replace(/\/+$/, "");
      const cleanPath = (opts.path || "/").startsWith("/") ? opts.path || "/" : `/${opts.path}`;
      resolvedUrl = `${cleanBase}${cleanPath}`;
    }
    if (!resolvedUrl) {
      throw new BadRequestError({ message: "Either targetUrl or credential baseUrl + path is required." });
    }
    const logTarget = sanitizeTargetForLog(resolvedUrl);

    // Check delegation limits if bound
    let delegatorUserId: string | null = null;
    if (session.delegationId) {
      const delegation = await agentVaultCeDAL.findDelegationById(
        session.projectId,
        session.delegationId
      );
      if (
        !delegation ||
        delegation.revokedAt ||
        new Date(delegation.expiresAt).getTime() <= Date.now()
      ) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "blocked",
          hookNotes: "Delegation expired or revoked"
        });
        throw new ForbiddenRequestError({ message: "Delegation is expired or revoked." });
      }
      if (delegation.maxCalls !== null && delegation.usedCalls >= delegation.maxCalls) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "rate_limited",
          hookNotes: `Delegation maxCalls (${delegation.maxCalls}) exceeded`
        });
        throw new RateLimitError({
          message: `Delegation call limit (${delegation.maxCalls}) exceeded.`
        });
      }
      delegatorUserId = delegation.delegatorUserId;
    }

    // Check bundle scope if session is scoped to bundles (credential, method, pathPatterns)
    if (session.bundleIds.length > 0) {
      const bundles = await agentVaultCeDAL.findAccessBundlesByIds(
        session.projectId,
        session.bundleIds
      );
      const allRules = bundles.flatMap((b) => b.rules);
      const methodUpper = opts.method.toUpperCase();
      let reqPathname = "/";
      try {
        reqPathname = new URL(resolvedUrl).pathname;
      } catch {
        reqPathname = opts.path || "/";
      }
      const matchingRule = allRules.find((r) => {
        if (r.credentialId !== cred.id) return false;
        if (r.methods && r.methods.length > 0) {
          const allowedMethods = r.methods.map((m) => m.toUpperCase());
          if (!allowedMethods.includes("*") && !allowedMethods.includes(methodUpper)) return false;
        }
        if (r.pathPatterns && r.pathPatterns.length > 0) {
          if (!isPathAllowed(reqPathname, r.pathPatterns)) return false;
        }
        return true;
      });
      if (!matchingRule) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: methodUpper,
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "blocked",
          hookNotes: "Credential, method, or path not permitted by session access bundles"
        });
        throw new ForbiddenRequestError({
          message: `Request '${methodUpper} ${reqPathname}' on credential '${cred.slug}' is not permitted by the session's access bundles.`
        });
      }
    }

    // Check project quotas (RPM / daily / monthly tokens & cost)
    const quotaAlertNotes: string[] = [];
    const quotas = await agentVaultCeDAL.listQuotas(session.projectId);
    if (quotas.length > 0) {
      const monthStart = new Date(Date.now() - 30 * 86_400_000);
      const [lastMinCount, lastDayCount, monthlyUsage] = await Promise.all([
        agentVaultCeDAL.countRequestsSince(session.projectId, new Date(Date.now() - 60_000)),
        agentVaultCeDAL.countRequestsSince(session.projectId, new Date(Date.now() - 86_400_000)),
        agentVaultCeDAL.sumUsageSince(session.projectId, monthStart)
      ]);
      const exceededRpm = quotas.find((q) => q.rpmLimit !== null && lastMinCount >= q.rpmLimit);
      if (exceededRpm) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "rate_limited",
          hookNotes: `RPM quota (${exceededRpm.rpmLimit}) exceeded`
        });
        throw new RateLimitError({
          message: `Agent Vault RPM quota (${exceededRpm.rpmLimit}/min) exceeded.`
        });
      }
      const exceededDaily = quotas.find(
        (q) => q.dailyRequestLimit !== null && lastDayCount >= q.dailyRequestLimit
      );
      if (exceededDaily) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "rate_limited",
          hookNotes: `Daily request quota (${exceededDaily.dailyRequestLimit}) exceeded`
        });
        throw new RateLimitError({
          message: `Agent Vault daily request quota (${exceededDaily.dailyRequestLimit}/day) exceeded.`
        });
      }
      const exceededTokens = quotas.find(
        (q) => q.monthlyTokenLimit !== null && monthlyUsage.totalTokens >= q.monthlyTokenLimit
      );
      if (exceededTokens) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "rate_limited",
          hookNotes: `Monthly token quota (${exceededTokens.monthlyTokenLimit}) exceeded (100%)`
        });
        throw new RateLimitError({
          message: `Agent Vault monthly token quota (${exceededTokens.monthlyTokenLimit} tokens) exceeded.`
        });
      }
      const exceededCost = quotas.find(
        (q) =>
          q.monthlyCostCentsLimit !== null &&
          monthlyUsage.totalCostMicroUsd >= q.monthlyCostCentsLimit * 10_000
      );
      if (exceededCost) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "rate_limited",
          hookNotes: `Monthly cost quota (${exceededCost.monthlyCostCentsLimit} cents) exceeded (100%)`
        });
        throw new RateLimitError({
          message: `Agent Vault monthly cost quota ($${((exceededCost.monthlyCostCentsLimit ?? 0) / 100).toFixed(2)}) exceeded.`
        });
      }
      const warn80 = quotas.find(
        (q) =>
          (q.monthlyTokenLimit !== null &&
            monthlyUsage.totalTokens >= q.monthlyTokenLimit * 0.8) ||
          (q.dailyRequestLimit !== null && lastDayCount >= q.dailyRequestLimit * 0.8)
      );
      if (warn80) {
        quotaAlertNotes.push("Quota threshold >= 80% reached");
      }
    }

    // SSRF & Host/Method/Path policy validation
    const ssrf = validateTargetUrlSsrf(resolvedUrl, {
      allowedHosts: cred.allowedHosts,
      allowedMethods: cred.allowedMethods,
      allowedPathPatterns: cred.allowedPathPatterns,
      allowPrivateNetwork: cred.allowPrivateNetwork,
      method: opts.method
    });
    if (!ssrf.allowed || !ssrf.parsedUrl) {
      await agentVaultCeDAL.createSessionLog({
        sessionId: session.id,
        projectId: session.projectId,
        orgId: session.orgId,
        credentialId: cred.id,
        method: opts.method.toUpperCase(),
        targetUrl: logTarget,
        latencyMs: Date.now() - started,
        decision: "blocked",
        hookNotes: ssrf.reason || "SSRF or policy denied"
      });
      throw new ForbiddenRequestError({ message: ssrf.reason || "Target URL blocked by policy." });
    }

    // Pre-Request Hooks (in-process + external webhook hooks)
    const hooks = await agentVaultCeDAL.listHooks(session.projectId);
    let requestBody = opts.body ?? "";
    const hookNotes: string[] = [...quotaAlertNotes];
    const isMcpService = cred.serviceType === "mcp";
    const mcpEvaluation = isMcpService ? evaluateMcpToolCalls(requestBody, cred.allowedTools) : null;
    const mcpLogFields = isMcpService ? { serviceType: "mcp" as const, mcp: mcpEvaluation?.calls ?? [] } : {};
    if (mcpEvaluation && !mcpEvaluation.allowed) {
      await agentVaultCeDAL.createSessionLog({
        sessionId: session.id,
        projectId: session.projectId,
        orgId: session.orgId,
        credentialId: cred.id,
        method: opts.method.toUpperCase(),
        targetUrl: logTarget,
        latencyMs: Date.now() - started,
        decision: "blocked",
        hookNotes: mcpEvaluation.reason ?? "MCP tool not allowed",
        ...mcpLogFields
      });
      throw new ForbiddenRequestError({ message: mcpEvaluation.reason ?? "MCP tool not allowed." });
    }

    const preHook = evaluateGuardrailHooks("pre", hooks, requestBody);
    if (preHook.blocked) {
      await agentVaultCeDAL.createSessionLog({
        sessionId: session.id,
        projectId: session.projectId,
        orgId: session.orgId,
        credentialId: cred.id,
        method: opts.method.toUpperCase(),
        targetUrl: logTarget,
        latencyMs: Date.now() - started,
        decision: "blocked",
        hookNotes: preHook.reason || "Blocked by pre-request hook"
      });
      throw new ForbiddenRequestError({
        message: preHook.reason || "Request blocked by Agent Vault pre-hook."
      });
    }
    requestBody = preHook.transformedText;
    hookNotes.push(...preHook.notes);

    if (preHook.approvalHook) {
      const fingerprint = computeRequestFingerprint({
        sessionId: session.id,
        credentialId: cred.id,
        method: opts.method,
        url: resolvedUrl,
        body: requestBody
      });
      const logApprovalDecision = (decision: "blocked" | "pending_approval", note: string) =>
        agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision,
          hookNotes: note
        });

      if (opts.approvalId) {
        const consumed = await avApproval.consumeGrant({
          projectId: session.projectId,
          requestId: opts.approvalId,
          fingerprint
        });
        if (!consumed) {
          await logApprovalDecision("blocked", `Approval ${opts.approvalId} is not valid for this request`);
          throw new ForbiddenRequestError({
            message:
              "The approval is not granted yet, has expired, was already used, or was issued for a different request."
          });
        }
        hookNotes.push(`${preHook.approvalHook.name}: approved by ${opts.approvalId}`);
      } else {
        const requester = await describeActor(session.actorType, session.actorId);
        const { requestId } = await avApproval.requestApproval({
          orgId: session.orgId,
          projectId: session.projectId,
          session: { actorType: session.actorType, actorId: session.actorId, ...requester },
          request: {
            hookId: preHook.approvalHook.id,
            credentialId: cred.id,
            method: opts.method.toUpperCase(),
            target: logTarget,
            fingerprint,
            sessionId: session.id
          }
        });
        await logApprovalDecision("pending_approval", `Waiting for approval ${requestId}`);
        return {
          status: 202,
          contentType: "application/json",
          body: JSON.stringify({
            status: "pending_approval",
            approvalRequestId: requestId,
            pollUrl: `/api/v4/ce/agent-vault/approvals/${requestId}`
          }),
          latencyMs: Date.now() - started,
          redactedCount: 0,
          hookNotes,
          usage: null
        };
      }
    }

    const webhookPreHooks = hooks.filter(
      (h) => h.isActive && h.stage === "pre" && h.hookType === "webhook" && typeof h.config.url === "string"
    );
    if (webhookPreHooks.length > 0) {
      const webhookResults = await Promise.all(
        webhookPreHooks.map(async (wh) => {
          const whUrl = String(wh.config.url);
          const deny = (reason: string) => ({ allow: false, reason });
          const urlCheck = validateWebhookHookUrl(whUrl);
          if (!urlCheck.ok) return deny(`Webhook '${wh.name}' is not usable: ${urlCheck.reason}`);
          const hookBody = JSON.stringify({
            hookName: wh.name,
            method: opts.method.toUpperCase(),
            targetUrl: logTarget,
            body: requestBody.slice(0, HOOK_MAX_REQUEST_BYTES)
          });
          const hookHeaders: Record<string, string> = { "Content-Type": "application/json" };
          const signingSecret = await readHookSigningSecret(session.orgId, wh.config);
          if (signingSecret) {
            const id = `msg_${crypto.randomUUID()}`;
            const timestamp = Math.floor(Date.now() / 1000);
            hookHeaders["webhook-id"] = id;
            hookHeaders["webhook-timestamp"] = String(timestamp);
            hookHeaders["webhook-signature"] = signStandardWebhook({
              secretBase64: signingSecret,
              id,
              timestamp,
              body: hookBody
            });
          }
          try {
            const resp = await guardedFetch(whUrl, {
              method: "POST",
              headers: hookHeaders,
              body: hookBody,
              allowPrivateNetwork: false,
              timeoutMs: HOOK_TIMEOUT_MS,
              maxResponseBytes: HOOK_MAX_RESPONSE_BYTES
            });
            if (resp.status < 200 || resp.status > 299) {
              return deny(`Webhook '${wh.name}' returned HTTP ${resp.status}`);
            }
            const parsed = JSON.parse(resp.text) as { allow?: unknown; reason?: unknown };
            if (typeof parsed.allow !== "boolean") {
              return deny(`Webhook '${wh.name}' did not return an explicit allow or deny decision.`);
            }
            return {
              allow: parsed.allow,
              reason: typeof parsed.reason === "string" && parsed.reason ? parsed.reason : `Blocked by webhook '${wh.name}'`
            };
          } catch {
            return deny(`Webhook '${wh.name}' did not answer with a valid decision in time.`);
          }
        })
      );
      const denied = webhookResults.find((r) => !r.allow);
      if (denied) {
        await agentVaultCeDAL.createSessionLog({
          sessionId: session.id,
          projectId: session.projectId,
          orgId: session.orgId,
          credentialId: cred.id,
          method: opts.method.toUpperCase(),
          targetUrl: logTarget,
          latencyMs: Date.now() - started,
          decision: "blocked",
          hookNotes: denied.reason
        });
        throw new ForbiddenRequestError({ message: denied.reason });
      }
    }

    // Decrypt credentials (personal value override or OAuth token if present)
    const effectiveUserId = delegatorUserId || session.actorId;
    const personal = await agentVaultCeDAL.findPersonalValue(cred.id, effectiveUserId);
    const payload = personal
      ? await decryptJson<TAvCredentialPayload>(cred.orgId, personal.encryptedPayload)
      : await decryptJson<TAvCredentialPayload>(cred.orgId, cred.encryptedPayload);

    const forwardHeaders: Record<string, string> = {};

    const targetUrlObj = new URL(ssrf.parsedUrl.toString());
    const extraSecretsToMask: string[] = [];

    // 3-Legged OAuth user token injection if an OAuth connection is linked to this credential
    const linkedOAuth = await agentVaultCeDAL.findOAuthConnectionByCredentialId(
      session.projectId,
      cred.id
    );
    if (linkedOAuth) {
      let userTok = await agentVaultCeDAL.findOAuthUserToken(linkedOAuth.id, effectiveUserId);
      if (
        userTok &&
        userTok.expiresAt &&
        new Date(userTok.expiresAt).getTime() <= Date.now() + 5 * 60_000
      ) {
        await refreshOAuthUserTokenInternal(linkedOAuth.id, effectiveUserId);
        userTok = await agentVaultCeDAL.findOAuthUserToken(linkedOAuth.id, effectiveUserId);
      }
      if (userTok) {
        const decryptedOAuth = await decryptJson<{ accessToken: string }>(
          cred.orgId,
          userTok.encryptedTokens
        );
        if (decryptedOAuth.accessToken) {
          forwardHeaders.Authorization = `Bearer ${decryptedOAuth.accessToken}`;
          extraSecretsToMask.push(decryptedOAuth.accessToken);
        }
      }
    }

    if (!forwardHeaders.Authorization) {
      if (cred.authType === "api_key_header" && payload.apiKey) {
        forwardHeaders[payload.headerName || "X-API-Key"] = payload.apiKey;
      } else if (cred.authType === "bearer_token" && payload.token) {
        forwardHeaders.Authorization = payload.token.startsWith("Bearer ")
          ? payload.token
          : `Bearer ${payload.token}`;
      } else if (cred.authType === "basic_auth" && payload.username) {
        const encoded = Buffer.from(
          `${payload.username}:${payload.password || ""}`,
          "utf8"
        ).toString("base64");
        forwardHeaders.Authorization = `Basic ${encoded}`;
        extraSecretsToMask.push(encoded);
      } else if (cred.authType === "query_param" && payload.apiKey) {
        targetUrlObj.searchParams.set(payload.queryParamName || "api_key", payload.apiKey);
      } else if (cred.authType === "custom_headers" && payload.customHeaders) {
        for (const [hk, hv] of Object.entries(payload.customHeaders)) {
          forwardHeaders[hk] = hv;
        }
      } else if (
        cred.authType === "oauth2_client_credentials" &&
        payload.tokenUrl &&
        payload.clientId &&
        payload.clientSecret
      ) {
        const accessToken = await fetchClientCredentialsToken(cred.id, {
          tokenUrl: payload.tokenUrl,
          clientId: payload.clientId,
          clientSecret: payload.clientSecret
        });
        if (accessToken) {
          forwardHeaders.Authorization = `Bearer ${accessToken}`;
          extraSecretsToMask.push(accessToken);
        }
      }
    }

    const methodForUpstream = opts.method.toUpperCase();
    if (Buffer.byteLength(requestBody, "utf8") > MAX_REQUEST_BODY_BYTES) {
      throw new BadRequestError({
        message: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES} byte limit of Agent Vault.`
      });
    }
    let upstreamResp: { status: number; headers: Headers; text: string };
    try {
      upstreamResp = await guardedFetch(targetUrlObj.toString(), {
        method: methodForUpstream,
        headers: buildForwardHeaders(opts.headers ?? {}, forwardHeaders),
        body: methodForUpstream !== "GET" && methodForUpstream !== "HEAD" && requestBody ? requestBody : undefined,
        allowPrivateNetwork: cred.allowPrivateNetwork,
        timeoutMs: UPSTREAM_TIMEOUT_MS,
        maxResponseBytes: MAX_UPSTREAM_RESPONSE_BYTES
      });
    } catch (err) {
      await agentVaultCeDAL.createSessionLog({
        sessionId: session.id,
        projectId: session.projectId,
        orgId: session.orgId,
        credentialId: cred.id,
        method: methodForUpstream,
        targetUrl: logTarget,
        latencyMs: Date.now() - started,
        decision: "blocked",
        hookNotes: "Upstream request failed or was refused"
      });
      throw new BadRequestError({
        message: `The upstream request to '${targetUrlObj.host}' was not completed: ${err instanceof Error ? err.message : "unknown error"}`
      });
    }
    const rawResponseBody = upstreamResp.text;

    // Post-Response Hooks + Leak Prevention Masking
    const postHook = evaluateGuardrailHooks("post", hooks, rawResponseBody);
    hookNotes.push(...postHook.notes);
    const secretsToMask = [...extractSecretsForLeakMasking(payload), ...extraSecretsToMask];
    const leakMasked = redactLeakedSecrets(postHook.transformedText, secretsToMask);
    if (leakMasked.redactedCount > 0) {
      hookNotes.push(`Leak prevention redacted ${leakMasked.redactedCount} secret(s)`);
    }

    const latencyMs = Date.now() - started;
    if (session.delegationId) {
      await agentVaultCeDAL.incrementDelegationCalls(session.delegationId);
    }
    await agentVaultCeDAL.touchSessionLastUsed(session.id);

    const usage = parseLlmUsageFromResponse(rawResponseBody);
    await agentVaultCeDAL.createUsageRecord({
      projectId: session.projectId,
      orgId: session.orgId,
      sessionId: session.id,
      credentialId: cred.id,
      provider: usage.provider,
      model: usage.model,
      promptTokens: usage.promptTokens,
      completionTokens: usage.completionTokens,
      totalTokens: usage.totalTokens,
      estimatedCostMicroUsd: usage.estimatedCostMicroUsd
    });

    await agentVaultCeDAL.createSessionLog({
      sessionId: session.id,
      projectId: session.projectId,
      orgId: session.orgId,
      credentialId: cred.id,
      method: opts.method.toUpperCase(),
      targetUrl: logTarget,
      statusCode: upstreamResp.status,
      latencyMs,
      decision: leakMasked.redactedCount > 0 || hookNotes.length > 0 ? "redacted" : "allowed",
      hookNotes: hookNotes.length > 0 ? hookNotes.join("; ") : null,
      ...mcpLogFields
    });

    return {
      status: upstreamResp.status,
      contentType: upstreamResp.headers.get("content-type") || "application/json",
      body: leakMasked.text,
      latencyMs,
      redactedCount: leakMasked.redactedCount,
      hookNotes,
      usage
    };
  };

  // Skill execution with server-side credential/password & variable template interpolation
  const executeSkillByName = async (opts: {
    sessionToken: string;
    skillName: string;
    args?: Record<string, string>;
    bodyTemplate?: string;
    headers?: Record<string, string>;
  }) => {
    const session = await agentVaultCeDAL.findSessionByTokenHash(
      hashSessionToken(opts.sessionToken)
    );
    if (!session || session.revokedAt || new Date(session.expiresAt).getTime() <= Date.now()) {
      throw new ForbiddenRequestError({
        message: "Invalid, expired, or revoked Agent Vault session token."
      });
    }
    const skill = await agentVaultCeDAL.findSkillByName(session.projectId, opts.skillName);
    if (!skill) {
      throw new NotFoundError({ message: `Agent Vault skill '${opts.skillName}' not found.` });
    }
    if (skill.requireApproval) {
      throw new ForbiddenRequestError({
        message: `Skill '${skill.name}' requires human approval before execution.`
      });
    }
    if (!skill.credentialId) {
      throw new BadRequestError({
        message: `Skill '${skill.name}' is not bound to a credential.`
      });
    }
    const cred = await agentVaultCeDAL.findCredentialById(session.projectId, skill.credentialId);
    if (!cred) {
      throw new NotFoundError({ message: "Credential bound to skill no longer exists." });
    }

    const personal = await agentVaultCeDAL.findPersonalValue(cred.id, session.actorId);
    const credPayload = personal
      ? await decryptJson<TAvCredentialPayload>(cred.orgId, personal.encryptedPayload)
      : await decryptJson<TAvCredentialPayload>(cred.orgId, cred.encryptedPayload);
    const variables = await agentVaultCeDAL.listVariables(session.projectId);
    const varMap = new Map(variables.map((v) => [v.key, v.value]));
    const argsMap = opts.args ?? {};

    const requiredFields = Array.isArray(skill.inputSchema?.required)
      ? (skill.inputSchema.required as unknown[]).filter((f): f is string => typeof f === "string")
      : [];
    const missingRequired = requiredFields.filter(
      (field) => argsMap[field] === undefined || argsMap[field] === ""
    );
    if (missingRequired.length > 0) {
      throw new BadRequestError({
        message: `Skill '${skill.name}' missing required input argument(s): ${missingRequired.join(", ")}.`
      });
    }

    const templateValues: Record<string, string> = {
      "credential.username": credPayload.username ?? "",
      "credential.password": credPayload.password ?? "",
      "credential.apiKey": credPayload.apiKey ?? "",
      "credential.token": credPayload.token ?? ""
    };
    for (const [key, value] of varMap) templateValues[`var.${key}`] = value;
    for (const [key, value] of Object.entries(argsMap)) {
      templateValues[`args.${key}`] = value;
      if (!(key in templateValues)) templateValues[key] = value;
    }

    const interpolate = (template: string, surface: TTemplateSurface) => {
      const result = substituteTemplate(template, surface, templateValues);
      if (!result.ok) {
        throw new BadRequestError({ message: `Skill '${skill.name}' could not be rendered: ${result.reason}` });
      }
      return result.text;
    };

    const resolvedPath = interpolate(skill.pathTemplate, "path");
    const bodyLooksJson = /^\s*[{[]/.test(opts.bodyTemplate ?? "");
    const resolvedBody = opts.bodyTemplate ? interpolate(opts.bodyTemplate, bodyLooksJson ? "json" : "raw") : undefined;

    return executeBrokeredRequest({
      sessionToken: opts.sessionToken,
      credentialSlug: cred.slug,
      method: skill.method,
      path: resolvedPath,
      headers: opts.headers,
      body: resolvedBody
    });
  };

  const scheduler = createAgentVaultCeScheduler({
    agentVaultCeDAL,
    refreshOAuthToken: refreshOAuthUserTokenInternal
  });

  const getSessionLogStorage = async (actor: TActorContext, projectId: string) => {
    await assertOrgMember(actor);
    const row = await agentVaultCeDAL.getSessionLogStorage(projectId);
    if (!row) {
      return {
        projectId,
        storageBackend: "db" as const,
        s3Bucket: null,
        s3Region: null,
        s3Endpoint: null,
        s3Prefix: "agent-vault-logs/",
        s3ForcePathStyle: false,
        hasS3Credentials: false,
        alertWebhookUrl: null
      };
    }
    return {
      projectId: row.projectId,
      storageBackend: row.storageBackend as "db" | "s3",
      s3Bucket: row.s3Bucket ?? null,
      s3Region: row.s3Region ?? null,
      s3Endpoint: row.s3Endpoint ?? null,
      s3Prefix: row.s3Prefix ?? "agent-vault-logs/",
      s3ForcePathStyle: Boolean(row.s3ForcePathStyle),
      hasS3Credentials: Boolean(row.encryptedS3Credentials),
      alertWebhookUrl: row.alertWebhookUrl ?? null
    };
  };

  const upsertSessionLogStorage = async (
    actor: TActorContext,
    projectId: string,
    input: {
      storageBackend: "db" | "s3";
      s3Bucket?: string | null;
      s3Region?: string | null;
      s3Endpoint?: string | null;
      s3Prefix?: string;
      s3ForcePathStyle?: boolean;
      s3AccessKeyId?: string;
      s3SecretAccessKey?: string;
      alertWebhookUrl?: string | null;
    }
  ) => {
    await assertOrgAdmin(actor);
    if (input.storageBackend === "s3" && !input.s3Bucket?.trim()) {
      throw new BadRequestError({ message: "s3Bucket is required when storageBackend is 's3'." });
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
    const saved = await agentVaultCeDAL.upsertSessionLogStorage({
      projectId,
      orgId: actor.org.id,
      storageBackend: input.storageBackend,
      s3Bucket: input.s3Bucket?.trim() || null,
      s3Region: input.s3Region?.trim() || null,
      s3Endpoint: input.s3Endpoint?.trim() || null,
      s3Prefix: input.s3Prefix?.trim() || "agent-vault-logs/",
      s3ForcePathStyle: Boolean(input.s3ForcePathStyle),
      ...(encryptedS3Credentials ? { encryptedS3Credentials } : {}),
      alertWebhookUrl: input.alertWebhookUrl?.trim() || null
    });
    return {
      projectId: saved.projectId,
      storageBackend: saved.storageBackend as "db" | "s3",
      s3Bucket: saved.s3Bucket ?? null,
      s3Region: saved.s3Region ?? null,
      s3Endpoint: saved.s3Endpoint ?? null,
      s3Prefix: saved.s3Prefix ?? "agent-vault-logs/",
      s3ForcePathStyle: Boolean(saved.s3ForcePathStyle),
      hasS3Credentials: Boolean(saved.encryptedS3Credentials),
      alertWebhookUrl: saved.alertWebhookUrl ?? null
    };
  };

  const testSessionLogStorage = async (
    actor: TActorContext,
    input: { s3Endpoint?: string | null; s3Bucket?: string | null; s3Region?: string | null }
  ) => {
    await assertOrgAdmin(actor);
    if (!input.s3Bucket?.trim()) {
      return { ok: false, message: "S3 bucket name is required." };
    }
    const endpoint =
      input.s3Endpoint?.trim() || `https://s3.${input.s3Region || "us-east-1"}.amazonaws.com`;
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

  const runLogsRetentionSweep = async () => agentVaultCeDAL.pruneOldSessionLogs(SESSION_LOG_RETENTION_DAYS);

  return {
    scheduler,
    listCredentials,
    createCredential,
    updateCredential,
    deleteCredential,
    upsertPersonalValue,
    deletePersonalValue,
    listSessions,
    createSession,
    revokeSession,
    listAccessBundles,
    createAccessBundle,
    updateAccessBundle,
    deleteAccessBundle,
    listDelegations,
    createDelegation,
    revokeDelegation,
    listOAuthConnections,
    createOAuthConnection,
    deleteOAuthConnection,
    buildOAuthAuthorizeUrl,
    handleOAuthCallback,
    listVariables,
    upsertVariable,
    deleteVariable,
    getProxyCa,
    generateProxyCa,
    listSkills,
    createSkill,
    updateSkill,
    deleteSkill,
    listHooks,
    createHook,
    updateHook,
    deleteHook,
    listSessionLogs,
    exportSessionLogs,
    listQuotas,
    upsertQuota,
    deleteQuota,
    getUsageSummary,
    executeBrokeredRequest,
    getApprovalStatus,
    executeSkillByName,
    getSessionLogStorage,
    upsertSessionLogStorage,
    testSessionLogStorage,
    runLogsRetentionSweep
  };
};
