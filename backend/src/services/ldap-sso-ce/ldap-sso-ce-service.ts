import { TActorContext } from "@app/domains/lib/actor-context";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { logger } from "@app/lib/logger";
import {
  BadRequestError,
  ForbiddenRequestError,
  NotFoundError,
  UnauthorizedError
} from "@app/lib/errors";
import { TSsoCeSessionServiceFactory } from "@app/services/sso-ce/sso-ce-session-service";

import { createLdapJsClientAdapter } from "./ldap-sso-ce-client";
import { normalizeEnforceSsoFlag } from "../sso-ce/sso-ce-policy-fns";
import { TLdapSsoCeDALFactory } from "./ldap-sso-ce-dal";
import {
  buildGroupSearchFilter,
  buildUserSearchFilter,
  escapeLdapFilterValue,
  extractLdapAttribute,
  isEmailDomainAllowed,
  validateCaCertPem,
  validateLdapConfigInput,
  validateLdapUrl
} from "./ldap-sso-ce-fns";
import { planGroupMembershipChanges } from "./ldap-sso-ce-sync-fns";
import {
  TCeLdapConfigPublic,
  TCeLdapConfigRow,
  TCeLdapConfigUpsertInput,
  TCeLdapTestConnectionInput,
  TLdapClientAdapter,
  TLdapClientSession
} from "./ldap-sso-ce-types";

type TLdapSsoCeServiceDeps = {
  ldapSsoCeDAL: TLdapSsoCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  ssoCeSessionService: Pick<TSsoCeSessionServiceFactory, "provisionAndIssueTokens">;
  ldapClientAdapter?: TLdapClientAdapter;
  requestGroupSync?: (orgId: string) => Promise<void>;
};

export type TLdapSsoCeServiceFactory = ReturnType<typeof ldapSsoCeServiceFactory>;

const formatPublicConfig = (row: TCeLdapConfigRow): TCeLdapConfigPublic => ({
  id: row.id,
  orgId: row.orgId,
  isActive: row.isActive,
  url: row.url,
  bindDN: row.bindDN,
  hasBindPass: Boolean(row.encryptedBindPass),
  searchBase: row.searchBase,
  searchFilter: row.searchFilter,
  uniqueUserAttribute: row.uniqueUserAttribute,
  emailAttribute: row.emailAttribute,
  firstNameAttribute: row.firstNameAttribute,
  lastNameAttribute: row.lastNameAttribute,
  groupSearchBase: row.groupSearchBase,
  groupSearchFilter: row.groupSearchFilter,
  groupNameAttribute: row.groupNameAttribute,
  caCert: row.caCert,
  tlsRejectUnauthorized: row.tlsRejectUnauthorized,
  allowedEmailDomains: row.allowedEmailDomains,
  autoProvisionUsers: row.autoProvisionUsers,
  manageGroupMemberships: row.manageGroupMemberships,
  useStartTls: Boolean(row.useStartTls),
  enforceSso: Boolean(row.enforceSso),
  resolveNestedGroups: Boolean(row.resolveNestedGroups),
  pruneRemovedGroupMemberships: row.pruneRemovedGroupMemberships ?? true,
  periodicSyncEnabled: Boolean(row.periodicSyncEnabled),
  syncIntervalMinutes: row.syncIntervalMinutes ?? 60,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

export const ldapSsoCeServiceFactory = ({
  ldapSsoCeDAL,
  orgPermissionService,
  kmsDataKeyService,
  ssoCeSessionService,
  ldapClientAdapter = createLdapJsClientAdapter(),
  requestGroupSync
}: TLdapSsoCeServiceDeps) => {
  const assertOrgSsoPerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Sso })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to ${action} SSO configuration`
      });
    }
  };

  const encryptBindPass = async (orgId: string, plainPass: string): Promise<Buffer> => {
    const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      orgId,
      type: KmsDataKey.Organization
    });
    return encryptor({ plainText: Buffer.from(plainPass, "utf8") }).cipherTextBlob;
  };

  const decryptBindPass = async (orgId: string, cipherTextBlob: Buffer): Promise<string> => {
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      orgId,
      type: KmsDataKey.Organization
    });
    return decryptor({ cipherTextBlob }).toString("utf8");
  };

  const getConfig = async (actor: TActorContext): Promise<TCeLdapConfigPublic | null> => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Read);
    const row = await ldapSsoCeDAL.findByOrgId(actor.org.id);
    return row ? formatPublicConfig(row) : null;
  };

  const upsertConfig = async (
    actor: TActorContext,
    input: TCeLdapConfigUpsertInput
  ): Promise<TCeLdapConfigPublic> => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Edit);
    const validated = validateLdapConfigInput(input);
    const existing = await ldapSsoCeDAL.findByOrgId(actor.org.id);

    const trimmedBindPass = input.bindPass?.trim();
    if (!existing && !trimmedBindPass) {
      throw new BadRequestError({
        message: "Bind Password is required when creating a new LDAP configuration."
      });
    }

    let encryptedBindPass: Buffer | undefined;
    if (trimmedBindPass) {
      encryptedBindPass = await encryptBindPass(actor.org.id, trimmedBindPass);
    }

    const saved = await ldapSsoCeDAL.upsertByOrgId(actor.org.id, {
      ...validated,
      useStartTls: Boolean(input.useStartTls),
      enforceSso: normalizeEnforceSsoFlag({
        enforceSso: Boolean(input.enforceSso),
        isActive: validated.isActive,
        isConfigComplete: Boolean(validated.url && validated.bindDN && validated.searchBase),
        providerLabel: "LDAP"
      }),
      resolveNestedGroups: Boolean(input.resolveNestedGroups),
      pruneRemovedGroupMemberships: input.pruneRemovedGroupMemberships ?? true,
      periodicSyncEnabled: Boolean(input.periodicSyncEnabled),
      syncIntervalMinutes: Math.max(5, Math.min(1440, input.syncIntervalMinutes ?? 60)),
      encryptedBindPass
    });
    return formatPublicConfig(saved);
  };

  const deleteConfig = async (actor: TActorContext): Promise<{ deleted: boolean }> => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Delete);
    const deleted = await ldapSsoCeDAL.deleteByOrgId(actor.org.id);
    return { deleted };
  };

  const testConnection = async (
    actor: TActorContext,
    input: TCeLdapTestConnectionInput
  ): Promise<{ ok: true; latencyMs: number; sampleEntryCount: number }> => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Edit);

    const url = validateLdapUrl(input.url);
    const bindDN = input.bindDN.trim();
    const searchBase = input.searchBase.trim();
    if (!bindDN) throw new BadRequestError({ message: "Bind DN is required." });
    if (!searchBase) throw new BadRequestError({ message: "Search Base is required." });
    const caCert = validateCaCertPem(input.caCert);

    let bindPass = input.bindPass?.trim() ?? "";
    if (!bindPass) {
      const existing = await ldapSsoCeDAL.findByOrgId(actor.org.id);
      if (!existing) {
        throw new BadRequestError({
          message: "Bind Password is required to test a new LDAP connection."
        });
      }
      bindPass = await decryptBindPass(actor.org.id, existing.encryptedBindPass);
    }

    const startedAt = Date.now();
    let session: TLdapClientSession | null = null;
    try {
      session = await ldapClientAdapter.connect({
        url,
        caCert,
        tlsRejectUnauthorized: input.tlsRejectUnauthorized ?? true
      });
      await session.bind(bindDN, bindPass);
      const entries = await session.search(searchBase, {
        scope: "sub",
        filter: "(objectClass=*)",
        sizeLimit: 1
      });
      return {
        ok: true,
        latencyMs: Date.now() - startedAt,
        sampleEntryCount: entries.length
      };
    } catch (err) {
      const detail = err instanceof Error ? err.message : "Unknown LDAP error";
      throw new BadRequestError({
        message: `LDAP connection test failed: ${detail}`
      });
    } finally {
      if (session) {
        await session.close();
      }
    }
  };

  const resolveActiveConfig = async (
    orgSlug: string
  ): Promise<{ enabled: boolean; organizationSlug: string }> => {
    const trimmed = orgSlug.trim();
    if (!trimmed) {
      return { enabled: false, organizationSlug: "" };
    }
    const found = await ldapSsoCeDAL.findActiveByOrgSlug(trimmed);
    return {
      enabled: Boolean(found),
      organizationSlug: found ? found.org.slug : trimmed
    };
  };

  const authenticateWithLdap = async ({
    organizationSlug,
    username,
    password,
    ip,
    userAgent
  }: {
    organizationSlug: string;
    username: string;
    password: string;
    ip: string;
    userAgent: string;
  }) => {
    const trimmedSlug = organizationSlug.trim();
    const trimmedUsername = username.trim();
    if (!trimmedSlug || !trimmedUsername || !password) {
      throw new BadRequestError({
        message: "Organization slug, username, and password are required."
      });
    }

    const found = await ldapSsoCeDAL.findActiveByOrgSlug(trimmedSlug);
    if (!found) {
      throw new NotFoundError({
        message: `No active CE LDAP configuration found for organization '${trimmedSlug}'.`
      });
    }

    const { config, org } = found;
    const bindPass = await decryptBindPass(org.id, config.encryptedBindPass);
    const userFilter = buildUserSearchFilter(config.searchFilter, trimmedUsername);

    let serviceSession: TLdapClientSession | null = null;
    let userSession: TLdapClientSession | null = null;

    try {
      try {
        serviceSession = await ldapClientAdapter.connect({
          url: config.url,
          caCert: config.caCert,
          tlsRejectUnauthorized: config.tlsRejectUnauthorized
        });
        await serviceSession.bind(config.bindDN, bindPass);
      } catch (err) {
        const detail = err instanceof Error ? err.message : "Unable to connect to LDAP directory";
        throw new BadRequestError({
          message: `LDAP directory connection failed: ${detail}`
        });
      }

      const matchedUsers = await serviceSession.search(config.searchBase, {
        scope: "sub",
        filter: userFilter,
        attributes: [
          config.uniqueUserAttribute,
          config.emailAttribute,
          config.firstNameAttribute,
          config.lastNameAttribute
        ]
      });

      if (matchedUsers.length === 0) {
        throw new UnauthorizedError({ message: "Invalid LDAP credentials." });
      }
      if (matchedUsers.length > 1) {
        throw new UnauthorizedError({
          message: "Multiple LDAP entries matched the username."
        });
      }

      const userEntry = matchedUsers[0];
      const email = extractLdapAttribute(userEntry, config.emailAttribute);
      if (!email || !email.includes("@")) {
        throw new BadRequestError({
          message: "LDAP user entry is missing a valid email address."
        });
      }

      const firstName = extractLdapAttribute(userEntry, config.firstNameAttribute) ?? null;
      const lastName = extractLdapAttribute(userEntry, config.lastNameAttribute) ?? null;

      try {
        userSession = await ldapClientAdapter.connect({
          url: config.url,
          caCert: config.caCert,
          tlsRejectUnauthorized: config.tlsRejectUnauthorized
        });
        await userSession.bind(userEntry.dn, password);
      } catch {
        throw new UnauthorizedError({ message: "Invalid LDAP credentials." });
      }

      if (!isEmailDomainAllowed(email, config.allowedEmailDomains)) {
        throw new ForbiddenRequestError({
          message: `Email domain for '${email}' is not allowed by this organization's LDAP policy.`
        });
      }

      let groups: string[] = [];
      if (config.manageGroupMemberships && config.groupSearchBase) {
        const groupFilter = buildGroupSearchFilter(
          config.groupSearchFilter,
          userEntry.dn,
          trimmedUsername
        );
        const groupEntries = await serviceSession.search(config.groupSearchBase, {
          scope: "sub",
          filter: groupFilter,
          attributes: [config.groupNameAttribute]
        });
        const uniqueGroups = new Set<string>();
        for (const groupEntry of groupEntries) {
          const groupName = extractLdapAttribute(groupEntry, config.groupNameAttribute);
          if (groupName) {
            uniqueGroups.add(groupName);
          }
        }
        groups = Array.from(uniqueGroups);
      }

      const sessionResult = await ssoCeSessionService.provisionAndIssueTokens({
        orgId: org.id,
        email,
        firstName,
        lastName,
        groups,
        manageGroupMemberships: config.manageGroupMemberships,
        autoProvisionUsers: config.autoProvisionUsers,
        authMethod: AuthMethod.LDAP,
        externalId: extractLdapAttribute(userEntry, config.uniqueUserAttribute) ?? undefined,
        ip,
        userAgent
      });

      return {
        ...sessionResult,
        organizationId: org.id,
        organizationSlug: org.slug,
        ldapDn: userEntry.dn,
        groups
      };
    } finally {
      if (userSession) {
        await userSession.close();
      }
      if (serviceSession) {
        await serviceSession.close();
      }
    }
  };

  const probeConnection = async ({
    orgId
  }: {
    orgId: string;
  }): Promise<{ ok: true } | { ok: false; error: string }> => {
    const config = await ldapSsoCeDAL.findByOrgId(orgId);
    if (!config || !config.isActive) return { ok: true };
    let session: TLdapClientSession | null = null;
    try {
      const bindPass = await decryptBindPass(orgId, config.encryptedBindPass);
      session = await ldapClientAdapter.connect({
        url: config.url,
        caCert: config.caCert,
        tlsRejectUnauthorized: config.tlsRejectUnauthorized
      });
      await session.bind(config.bindDN, bindPass);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Unable to connect to LDAP directory" };
    } finally {
      if (session) await session.close();
    }
  };

  const requestSyncNow = async (actor: TActorContext): Promise<{ requested: true }> => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Edit);
    const config = await ldapSsoCeDAL.findByOrgId(actor.org.id);
    if (!config) {
      throw new NotFoundError({ message: "CE LDAP SSO configuration not found." });
    }
    if (!config.isActive || !config.manageGroupMemberships || !config.groupSearchBase) {
      throw new BadRequestError({
        message: "Turn on group membership management and set a group search base before syncing groups."
      });
    }
    if (!requestGroupSync) {
      throw new BadRequestError({ message: "Group sync is not available on this instance." });
    }
    await requestGroupSync(actor.org.id);
    return { requested: true };
  };

  const syncGroups = async ({
    orgId
  }: {
    orgId: string;
  }): Promise<{
    skipped: boolean;
    checked: number;
    added: number;
    removed: number;
    missingFromDirectory: number;
  }> => {
    const summary = { skipped: false, checked: 0, added: 0, removed: 0, missingFromDirectory: 0 };
    const config = await ldapSsoCeDAL.findByOrgId(orgId);
    if (!config || !config.isActive || !config.manageGroupMemberships || !config.groupSearchBase) {
      return { ...summary, skipped: true };
    }

    const members = await ldapSsoCeDAL.listLdapAliasMembers(orgId);
    const [orgGroups, links] = await Promise.all([
      ldapSsoCeDAL.listOrgGroups(orgId),
      ldapSsoCeDAL.listUserGroupLinks(
        orgId,
        members.map((member) => member.userId)
      )
    ]);
    const groupIdsByUser = new Map<string, string[]>();
    links.forEach((link) => groupIdsByUser.set(link.userId, [...(groupIdsByUser.get(link.userId) ?? []), link.groupId]));

    const bindPass = await decryptBindPass(orgId, config.encryptedBindPass);
    let session: TLdapClientSession | null = null;
    try {
      try {
        session = await ldapClientAdapter.connect({
          url: config.url,
          caCert: config.caCert,
          tlsRejectUnauthorized: config.tlsRejectUnauthorized
        });
        await session.bind(config.bindDN, bindPass);
      } catch (err) {
        const detail = err instanceof Error ? err.message : "Unable to connect to LDAP directory";
        throw new BadRequestError({ message: `LDAP directory connection failed: ${detail}` });
      }

      for (const member of members) {
        // One directory connection, so lookups run one at a time to keep the load on the directory low.
        // eslint-disable-next-line no-await-in-loop
        const found = await session.search(config.searchBase, {
          scope: "sub",
          filter: `(${config.uniqueUserAttribute}=${escapeLdapFilterValue(member.externalId)})`,
          attributes: [config.uniqueUserAttribute],
          sizeLimit: 2
        });
        const entry = found.length === 1 ? found[0] : null;

        let directoryGroupNames: string[] = [];
        if (entry) {
          // eslint-disable-next-line no-await-in-loop
          const groupEntries = await session.search(config.groupSearchBase, {
            scope: "sub",
            filter: buildGroupSearchFilter(config.groupSearchFilter, entry.dn, member.externalId),
            attributes: [config.groupNameAttribute]
          });
          directoryGroupNames = groupEntries
            .map((groupEntry) => extractLdapAttribute(groupEntry, config.groupNameAttribute))
            .filter((name): name is string => Boolean(name));
        } else {
          summary.missingFromDirectory += 1;
        }

        const plan = planGroupMembershipChanges({
          directoryGroupNames,
          orgGroups,
          currentGroupIds: groupIdsByUser.get(member.userId) ?? [],
          prune: config.pruneRemovedGroupMemberships ?? true
        });
        summary.checked += 1;
        if (plan.toAdd.length > 0 || plan.toRemove.length > 0) {
          // eslint-disable-next-line no-await-in-loop
          await ldapSsoCeDAL.applyGroupMembershipChanges(orgId, member.userId, plan);
          summary.added += plan.toAdd.length;
          summary.removed += plan.toRemove.length;
          if (plan.toRemove.length > 0) {
            logger.info(
              { orgId, userId: member.userId, revoked: plan.toRemove.length },
              `ce-ldap: revoked group memberships the directory no longer lists [orgId=${orgId}] [userId=${member.userId}]`
            );
          }
        }
      }
    } finally {
      if (session) await session.close();
    }

    await ldapSsoCeDAL.markGroupSynced(orgId, new Date());
    return summary;
  };

  return {
    probeConnection,
    requestSyncNow,
    syncGroups,
    getConfig,
    upsertConfig,
    deleteConfig,
    testConnection,
    resolveActiveConfig,
    authenticateWithLdap
  };
};
