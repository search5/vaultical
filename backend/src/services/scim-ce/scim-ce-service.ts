import { TActorContext } from "@app/domains/lib/actor-context";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";

import { TScimCeDALFactory } from "./scim-ce-dal";
import {
  describeMissingScimPrerequisites,
  evaluateScimEmailChange,
  extractScimEmail,
  formatScimGroup,
  formatScimListResponse,
  formatScimUser,
  generateScimToken,
  hashScimToken,
  parseScimBoolean,
  parseScimFilter,
  parseScimMemberRemovalPath,
  slugifyGroupName
} from "./scim-ce-fns";
import {
  ScimHttpError,
  TCeScimEventRow,
  TCeScimTokenPublic,
  TCeScimTokenRow,
  TScimGroupPayload,
  TScimPatchOperation,
  TScimUserPayload
} from "./scim-ce-types";

type TScimCeServiceDeps = {
  scimCeDAL: TScimCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  recordScimAudit?: (input: {
    orgId: string;
    type: TScimAuditEventType;
    metadata: { tokenId: string; resourceId: string | null; summary: string };
  }) => Promise<void>;
};

export type TScimAuditEventType =
  | "ce-scim-user-create"
  | "ce-scim-user-update"
  | "ce-scim-user-delete"
  | "ce-scim-group-create"
  | "ce-scim-group-update"
  | "ce-scim-group-delete";

const AUDIT_ACTION_BY_METHOD: Record<string, "create" | "update" | "delete"> = {
  POST: "create",
  PUT: "update",
  PATCH: "update",
  DELETE: "delete"
};

export type TScimCeServiceFactory = ReturnType<typeof scimCeServiceFactory>;

const formatPublicToken = (row: TCeScimTokenRow): TCeScimTokenPublic => ({
  id: row.id,
  orgId: row.orgId,
  description: row.description,
  tokenPrefix: row.tokenPrefix,
  ttlDays: row.ttlDays,
  expiresAt: row.expiresAt,
  lastUsedAt: row.lastUsedAt,
  createdByUserId: row.createdByUserId,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

const extractMemberValues = (value: unknown): string[] => {
  if (Array.isArray(value)) {
    const out: string[] = [];
    for (const item of value as unknown[]) {
      if (item && typeof item === "object" && "value" in item) {
        const raw = (item as { value?: unknown }).value;
        if (typeof raw === "string" && raw.trim()) {
          out.push(raw.trim());
        }
      }
    }
    return out;
  }
  if (value && typeof value === "object" && "value" in value) {
    const raw = (value as { value?: unknown }).value;
    if (typeof raw === "string" && raw.trim()) {
      return [raw.trim()];
    }
  }
  return [];
};

export const scimCeServiceFactory = ({ scimCeDAL, orgPermissionService, recordScimAudit }: TScimCeServiceDeps) => {
  const guardEmailChange = async <T extends { email?: string }>(
    orgId: string,
    userId: string,
    updates: T
  ): Promise<T> => {
    if (updates.email === undefined) return updates;
    const existing = await scimCeDAL.findOrgUserById(orgId, userId);
    if (!existing) {
      throw new ScimHttpError(404, `User '${userId}' not found.`);
    }
    const context = await scimCeDAL.findEmailChangeContext(orgId, userId, updates.email);
    const decision = evaluateScimEmailChange({
      currentEmail: existing.email,
      newEmail: updates.email,
      ...context
    });
    if (decision.outcome === "rejected") {
      throw new ScimHttpError(decision.status, decision.detail, decision.scimType);
    }
    if (decision.outcome === "unchanged") {
      const { email: _unchanged, ...rest } = updates;
      return rest as T;
    }
    return updates;
  };

  const assertOrgScimPerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Scim })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to ${action} SCIM resources`
      });
    }
  };

  const listTokens = async (actor: TActorContext): Promise<TCeScimTokenPublic[]> => {
    await assertOrgScimPerm(actor, OrgPermissionActions.Read);
    const rows = await scimCeDAL.listTokensByOrg(actor.org.id);
    return rows.map(formatPublicToken);
  };

  const createToken = async (
    actor: TActorContext,
    input: { description?: string; ttlDays?: number | null }
  ): Promise<{ token: TCeScimTokenPublic; scimToken: string }> => {
    await assertOrgScimPerm(actor, OrgPermissionActions.Create);
    const missing = describeMissingScimPrerequisites(await scimCeDAL.findScimPrerequisiteState(actor.org.id));
    if (missing.length > 0) {
      throw new BadRequestError({
        message: `SCIM can be enabled only for organizations that have ${missing.join(" and ")}.`
      });
    }
    const description = (input.description ?? "").trim();
    const ttlDays = input.ttlDays ?? null;
    if (ttlDays !== null && (!Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 3650)) {
      throw new BadRequestError({ message: "ttlDays must be an integer between 1 and 3650." });
    }

    const { rawToken, tokenPrefix, tokenHash } = generateScimToken();
    const expiresAt = ttlDays ? new Date(Date.now() + ttlDays * 86_400_000) : null;
    const createdByUserId = actor.principal.type === "user" ? actor.principal.id : null;

    const row = await scimCeDAL.createToken({
      orgId: actor.org.id,
      description,
      tokenPrefix,
      tokenHash,
      ttlDays,
      expiresAt,
      createdByUserId
    });

    return { token: formatPublicToken(row), scimToken: rawToken };
  };

  const deleteToken = async (
    actor: TActorContext,
    tokenId: string
  ): Promise<{ deleted: boolean }> => {
    await assertOrgScimPerm(actor, OrgPermissionActions.Delete);
    const deleted = await scimCeDAL.deleteToken(actor.org.id, tokenId);
    if (!deleted) {
      throw new NotFoundError({ message: `SCIM token '${tokenId}' not found.` });
    }
    return { deleted: true };
  };

  const getPrerequisites = async (actor: TActorContext) => {
    await assertOrgScimPerm(actor, OrgPermissionActions.Read);
    const state = await scimCeDAL.findScimPrerequisiteState(actor.org.id);
    const missing = describeMissingScimPrerequisites(state);
    return {
      ready: missing.length === 0,
      hasVerifiedEmailDomain: state.hasVerifiedEmailDomain,
      hasActiveSamlOrOidc: state.hasActiveSaml || state.hasActiveOidc,
      missing
    };
  };

  const listEvents = async (actor: TActorContext, limit = 50): Promise<TCeScimEventRow[]> => {
    await assertOrgScimPerm(actor, OrgPermissionActions.Read);
    const safeLimit = Math.min(Math.max(1, limit), 100);
    return scimCeDAL.listEventsByOrg(actor.org.id, safeLimit);
  };

  const authenticateScimToken = async (
    authHeader?: string
  ): Promise<{ orgId: string; tokenId: string }> => {
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      throw new ScimHttpError(401, "Missing or invalid Authorization Bearer token.");
    }
    const rawToken = authHeader.slice("Bearer ".length).trim();
    if (!rawToken) {
      throw new ScimHttpError(401, "Empty SCIM Bearer token.");
    }
    const tokenHash = hashScimToken(rawToken);
    const tokenRow = await scimCeDAL.findTokenByHash(tokenHash);
    if (!tokenRow) {
      throw new ScimHttpError(401, "Invalid or revoked SCIM Bearer token.");
    }
    if (tokenRow.expiresAt && new Date(tokenRow.expiresAt).getTime() <= Date.now()) {
      throw new ScimHttpError(401, "SCIM Bearer token has expired.");
    }
    void scimCeDAL.touchTokenLastUsed(tokenRow.id);
    return { orgId: tokenRow.orgId, tokenId: tokenRow.id };
  };

  const recordEvent = async (input: {
    orgId: string;
    tokenId: string;
    method: string;
    path: string;
    resourceType: "User" | "Group";
    resourceId: string | null;
    statusCode: number;
    summary: string;
  }) => {
    try {
      await scimCeDAL.createEvent(input);
    } catch {
      // Do not fail SCIM provisioning response on telemetry insert failure
    }

    const action = AUDIT_ACTION_BY_METHOD[input.method];
    if (!recordScimAudit || !action) return;
    try {
      await recordScimAudit({
        orgId: input.orgId,
        type: `ce-scim-${input.resourceType.toLowerCase()}-${action}` as TScimAuditEventType,
        metadata: { tokenId: input.tokenId, resourceId: input.resourceId, summary: input.summary }
      });
    } catch {
      // Recording is best effort: a failed audit write must not fail the IdP's provisioning request.
    }
  };

  const listScimUsers = async ({
    orgId,
    baseUrl,
    filter,
    startIndex = 1,
    count = 100
  }: {
    orgId: string;
    baseUrl: string;
    filter?: string;
    startIndex?: number;
    count?: number;
  }) => {
    const safeStart = Math.max(1, startIndex);
    const safeCount = Math.min(Math.max(1, count), 200);
    const parsedFilter = parseScimFilter(filter);
    if (filter && filter.trim() && !parsedFilter) {
      throw new ScimHttpError(400, `Unsupported or invalid SCIM filter: '${filter}'.`, "invalidFilter");
    }
    const { users, totalResults } = await scimCeDAL.listOrgUsers(orgId, {
      filter: parsedFilter,
      startIndex: safeStart,
      count: safeCount
    });
    return formatScimListResponse(
      users.map((u) => formatScimUser(u, baseUrl)),
      totalResults,
      safeStart
    );
  };

  const getScimUser = async ({
    orgId,
    userId,
    baseUrl
  }: {
    orgId: string;
    userId: string;
    baseUrl: string;
  }) => {
    const user = await scimCeDAL.findOrgUserById(orgId, userId);
    if (!user) {
      throw new ScimHttpError(404, `User '${userId}' not found.`);
    }
    return formatScimUser(user, baseUrl);
  };

  const createScimUser = async ({
    orgId,
    tokenId,
    baseUrl,
    payload
  }: {
    orgId: string;
    tokenId: string;
    baseUrl: string;
    payload: TScimUserPayload;
  }) => {
    const email = extractScimEmail(payload);
    if (!email) {
      throw new ScimHttpError(
        400,
        "A valid email address is required in userName or emails.",
        "invalidValue"
      );
    }

    const existing = await scimCeDAL.findOrgUserByEmail(orgId, email);
    if (existing) {
      throw new ScimHttpError(
        409,
        `User '${email}' already exists in this organization.`,
        "uniqueness"
      );
    }

    const firstName = (payload.name?.givenName ?? "").trim() || email.split("@")[0];
    const lastName = (payload.name?.familyName ?? "").trim();
    const isActive = payload.active ?? true;

    const created = await scimCeDAL.createOrLinkOrgUser(orgId, {
      email,
      firstName,
      lastName,
      isActive,
      externalId: payload.externalId ?? null
    });

    await recordEvent({
      orgId,
      tokenId,
      method: "POST",
      path: "/Users",
      resourceType: "User",
      resourceId: created.id,
      statusCode: 201,
      summary: `Provisioned user ${created.email} (active=${created.isActive})`
    });

    return formatScimUser(created, baseUrl);
  };

  const replaceScimUser = async ({
    orgId,
    tokenId,
    userId,
    baseUrl,
    payload
  }: {
    orgId: string;
    tokenId: string;
    userId: string;
    baseUrl: string;
    payload: TScimUserPayload;
  }) => {
    const email = extractScimEmail(payload);
    const updates = await guardEmailChange(orgId, userId, {
      ...(email ? { email } : {}),
      firstName: (payload.name?.givenName ?? "").trim(),
      lastName: (payload.name?.familyName ?? "").trim(),
      isActive: payload.active ?? true,
      externalId: payload.externalId ?? null
    });
    const updated = await scimCeDAL.updateOrgUser(orgId, userId, updates);
    if (!updated) {
      throw new ScimHttpError(404, `User '${userId}' not found.`);
    }

    await recordEvent({
      orgId,
      tokenId,
      method: "PUT",
      path: `/Users/${userId}`,
      resourceType: "User",
      resourceId: updated.id,
      statusCode: 200,
      summary: `Replaced user ${updated.email} (active=${updated.isActive})`
    });

    return formatScimUser(updated, baseUrl);
  };

  const patchScimUser = async ({
    orgId,
    tokenId,
    userId,
    baseUrl,
    operations
  }: {
    orgId: string;
    tokenId: string;
    userId: string;
    baseUrl: string;
    operations: TScimPatchOperation[];
  }) => {
    const updates: {
      firstName?: string;
      lastName?: string;
      email?: string;
      isActive?: boolean;
      externalId?: string | null;
    } = {};

    for (const op of operations) {
      const opType = op.op.trim().toLowerCase();
      if (opType !== "replace" && opType !== "add" && opType !== "remove") continue;

      const pathLower = (op.path ?? "").trim().toLowerCase();
      if (!pathLower && op.value && typeof op.value === "object") {
        const obj = op.value as Record<string, unknown>;
        const activeVal = parseScimBoolean(obj.active);
        if (activeVal !== undefined) updates.isActive = activeVal;
        if (typeof obj.externalId === "string") updates.externalId = obj.externalId;
        if (typeof obj.userName === "string" && obj.userName.includes("@")) {
          updates.email = obj.userName.trim().toLowerCase();
        }
        if (obj.name && typeof obj.name === "object") {
          const nameObj = obj.name as Record<string, unknown>;
          if (typeof nameObj.givenName === "string") updates.firstName = nameObj.givenName.trim();
          if (typeof nameObj.familyName === "string") updates.lastName = nameObj.familyName.trim();
        }
      } else if (pathLower === "active") {
        const activeVal = parseScimBoolean(op.value);
        if (activeVal !== undefined) updates.isActive = activeVal;
      } else if (pathLower === "name.givenname" && typeof op.value === "string") {
        updates.firstName = op.value.trim();
      } else if (pathLower === "name.familyname" && typeof op.value === "string") {
        updates.lastName = op.value.trim();
      } else if (pathLower === "externalid") {
        updates.externalId = opType === "remove" ? null : String(op.value ?? "").trim() || null;
      } else if (pathLower === "username" && typeof op.value === "string" && op.value.includes("@")) {
        updates.email = op.value.trim().toLowerCase();
      }
    }

    const updated = await scimCeDAL.updateOrgUser(orgId, userId, await guardEmailChange(orgId, userId, updates));
    if (!updated) {
      throw new ScimHttpError(404, `User '${userId}' not found.`);
    }

    await recordEvent({
      orgId,
      tokenId,
      method: "PATCH",
      path: `/Users/${userId}`,
      resourceType: "User",
      resourceId: updated.id,
      statusCode: 200,
      summary: `Patched user ${updated.email} (active=${updated.isActive})`
    });

    return formatScimUser(updated, baseUrl);
  };

  const deleteScimUser = async ({
    orgId,
    tokenId,
    userId
  }: {
    orgId: string;
    tokenId: string;
    userId: string;
  }) => {
    const existing = await scimCeDAL.findOrgUserById(orgId, userId);
    if (!existing) {
      throw new ScimHttpError(404, `User '${userId}' not found.`);
    }
    await scimCeDAL.removeOrgUser(orgId, userId);

    await recordEvent({
      orgId,
      tokenId,
      method: "DELETE",
      path: `/Users/${userId}`,
      resourceType: "User",
      resourceId: userId,
      statusCode: 204,
      summary: `Removed user ${existing.email} from organization`
    });
  };

  const listScimGroups = async ({
    orgId,
    baseUrl,
    filter,
    startIndex = 1,
    count = 100
  }: {
    orgId: string;
    baseUrl: string;
    filter?: string;
    startIndex?: number;
    count?: number;
  }) => {
    const safeStart = Math.max(1, startIndex);
    const safeCount = Math.min(Math.max(1, count), 200);
    const parsedFilter = parseScimFilter(filter);
    if (filter && filter.trim() && !parsedFilter) {
      throw new ScimHttpError(400, `Unsupported or invalid SCIM filter: '${filter}'.`, "invalidFilter");
    }
    const { groups, totalResults } = await scimCeDAL.listOrgGroups(orgId, {
      filter: parsedFilter,
      startIndex: safeStart,
      count: safeCount
    });
    return formatScimListResponse(
      groups.map((g) => formatScimGroup(g, baseUrl)),
      totalResults,
      safeStart
    );
  };

  const getScimGroup = async ({
    orgId,
    groupId,
    baseUrl
  }: {
    orgId: string;
    groupId: string;
    baseUrl: string;
  }) => {
    const group = await scimCeDAL.findOrgGroupById(orgId, groupId);
    if (!group) {
      throw new ScimHttpError(404, `Group '${groupId}' not found.`);
    }
    return formatScimGroup(group, baseUrl);
  };

  const createScimGroup = async ({
    orgId,
    tokenId,
    baseUrl,
    payload
  }: {
    orgId: string;
    tokenId: string;
    baseUrl: string;
    payload: TScimGroupPayload;
  }) => {
    const displayName = (payload.displayName ?? "").trim();
    if (!displayName) {
      throw new ScimHttpError(400, "Group displayName is required.", "invalidValue");
    }
    const slug = slugifyGroupName(displayName);
    const conflict = await scimCeDAL.findOrgGroupByNameOrSlug(orgId, displayName, slug);
    if (conflict) {
      throw new ScimHttpError(
        409,
        `Group '${displayName}' already exists in this organization.`,
        "uniqueness"
      );
    }

    const memberUserIds = extractMemberValues(payload.members);
    const created = await scimCeDAL.createOrgGroup(orgId, {
      name: displayName,
      slug,
      externalId: payload.externalId ?? null,
      memberUserIds
    });

    await recordEvent({
      orgId,
      tokenId,
      method: "POST",
      path: "/Groups",
      resourceType: "Group",
      resourceId: created.id,
      statusCode: 201,
      summary: `Created group ${created.name} (members=${created.members.length})`
    });

    return formatScimGroup(created, baseUrl);
  };

  const replaceScimGroup = async ({
    orgId,
    tokenId,
    groupId,
    baseUrl,
    payload
  }: {
    orgId: string;
    tokenId: string;
    groupId: string;
    baseUrl: string;
    payload: TScimGroupPayload;
  }) => {
    const displayName = (payload.displayName ?? "").trim();
    if (!displayName) {
      throw new ScimHttpError(400, "Group displayName is required.", "invalidValue");
    }
    const slug = slugifyGroupName(displayName);
    const conflict = await scimCeDAL.findOrgGroupByNameOrSlug(orgId, displayName, slug, groupId);
    if (conflict) {
      throw new ScimHttpError(
        409,
        `Another group named '${displayName}' already exists.`,
        "uniqueness"
      );
    }

    const updated = await scimCeDAL.updateOrgGroup(orgId, groupId, {
      name: displayName,
      slug,
      externalId: payload.externalId ?? null,
      replaceMemberUserIds: extractMemberValues(payload.members)
    });
    if (!updated) {
      throw new ScimHttpError(404, `Group '${groupId}' not found.`);
    }

    await recordEvent({
      orgId,
      tokenId,
      method: "PUT",
      path: `/Groups/${groupId}`,
      resourceType: "Group",
      resourceId: updated.id,
      statusCode: 200,
      summary: `Replaced group ${updated.name} (members=${updated.members.length})`
    });

    return formatScimGroup(updated, baseUrl);
  };

  const patchScimGroup = async ({
    orgId,
    tokenId,
    groupId,
    baseUrl,
    operations
  }: {
    orgId: string;
    tokenId: string;
    groupId: string;
    baseUrl: string;
    operations: TScimPatchOperation[];
  }) => {
    const existing = await scimCeDAL.findOrgGroupById(orgId, groupId);
    if (!existing) {
      throw new ScimHttpError(404, `Group '${groupId}' not found.`);
    }

    let nextName: string | undefined;
    let nextSlug: string | undefined;
    let nextExternalId: string | null | undefined;
    let replaceMembers: string[] | undefined;
    const addMembers: string[] = [];
    const removeMembers: string[] = [];

    for (const op of operations) {
      const opType = op.op.trim().toLowerCase();
      const rawPath = (op.path ?? "").trim();
      const pathLower = rawPath.toLowerCase();

      if (!pathLower && op.value && typeof op.value === "object") {
        const obj = op.value as Record<string, unknown>;
        if (typeof obj.displayName === "string" && obj.displayName.trim()) {
          nextName = obj.displayName.trim();
          nextSlug = slugifyGroupName(nextName);
        }
        if (typeof obj.externalId === "string") {
          nextExternalId = obj.externalId.trim() || null;
        }
        if (Array.isArray(obj.members)) {
          if (opType === "add") {
            addMembers.push(...extractMemberValues(obj.members));
          } else if (opType === "remove") {
            removeMembers.push(...extractMemberValues(obj.members));
          } else {
            replaceMembers = extractMemberValues(obj.members);
          }
        }
        continue;
      }

      if (pathLower === "displayname" && typeof op.value === "string" && op.value.trim()) {
        nextName = op.value.trim();
        nextSlug = slugifyGroupName(nextName);
      } else if (pathLower === "externalid") {
        nextExternalId = opType === "remove" ? null : String(op.value ?? "").trim() || null;
      } else if (pathLower === "members") {
        if (opType === "add") {
          addMembers.push(...extractMemberValues(op.value));
        } else if (opType === "replace") {
          replaceMembers = extractMemberValues(op.value);
        } else if (opType === "remove") {
          const specified = extractMemberValues(op.value);
          if (specified.length > 0) {
            removeMembers.push(...specified);
          } else {
            replaceMembers = [];
          }
        }
      } else if (opType === "remove") {
        const targetId = parseScimMemberRemovalPath(rawPath);
        if (targetId) {
          removeMembers.push(targetId);
        }
      }
    }

    if (nextName && nextSlug) {
      const conflict = await scimCeDAL.findOrgGroupByNameOrSlug(orgId, nextName, nextSlug, groupId);
      if (conflict) {
        throw new ScimHttpError(
          409,
          `Another group named '${nextName}' already exists.`,
          "uniqueness"
        );
      }
    }

    const updated = await scimCeDAL.updateOrgGroup(orgId, groupId, {
      name: nextName,
      slug: nextSlug,
      externalId: nextExternalId,
      replaceMemberUserIds: replaceMembers,
      addMemberUserIds: addMembers.length > 0 ? addMembers : undefined,
      removeMemberUserIds: removeMembers.length > 0 ? removeMembers : undefined
    });
    if (!updated) {
      throw new ScimHttpError(404, `Group '${groupId}' not found.`);
    }

    await recordEvent({
      orgId,
      tokenId,
      method: "PATCH",
      path: `/Groups/${groupId}`,
      resourceType: "Group",
      resourceId: updated.id,
      statusCode: 200,
      summary: `Patched group ${updated.name} (members=${updated.members.length})`
    });

    return formatScimGroup(updated, baseUrl);
  };

  const deleteScimGroup = async ({
    orgId,
    tokenId,
    groupId
  }: {
    orgId: string;
    tokenId: string;
    groupId: string;
  }) => {
    const existing = await scimCeDAL.findOrgGroupById(orgId, groupId);
    if (!existing) {
      throw new ScimHttpError(404, `Group '${groupId}' not found.`);
    }
    await scimCeDAL.deleteOrgGroup(orgId, groupId);

    await recordEvent({
      orgId,
      tokenId,
      method: "DELETE",
      path: `/Groups/${groupId}`,
      resourceType: "Group",
      resourceId: groupId,
      statusCode: 204,
      summary: `Deleted group ${existing.name}`
    });
  };

  return {
    listTokens,
    createToken,
    deleteToken,
    getPrerequisites,
    listEvents,
    authenticateScimToken,
    listScimUsers,
    getScimUser,
    createScimUser,
    replaceScimUser,
    patchScimUser,
    deleteScimUser,
    listScimGroups,
    getScimGroup,
    createScimGroup,
    replaceScimGroup,
    patchScimGroup,
    deleteScimGroup
  };
};
