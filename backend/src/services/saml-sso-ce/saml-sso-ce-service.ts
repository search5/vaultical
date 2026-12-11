import crypto from "node:crypto";
import { CacheItem, CacheProvider, SAML, ValidateInResponseTo } from "@node-saml/node-saml";

import { TActorContext } from "@app/domains/lib/actor-context";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { TKeyStoreFactory } from "@app/keystore/keystore";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";
import { TSsoCeSessionServiceFactory } from "@app/services/sso-ce/sso-ce-session-service";

import { normalizeEnforceSsoFlag } from "../sso-ce/sso-ce-policy-fns";
import { TCeSamlConfigRow, TSamlSsoCeDALFactory } from "./saml-sso-ce-dal";
import {
  extractSamlProfileClaims,
  isEmailDomainAllowed,
  parseAndValidateIdpCert,
  validateSamlConfigInput
} from "./saml-sso-ce-fns";

const SAML_REQ_KEY_PREFIX = "ce:saml:req:";
const SAML_ASSERTION_KEY_PREFIX = "ce:saml:assertion:";
const SAML_TTL_SECONDS = 600;

type TSamlSsoCeServiceDeps = {
  samlSsoCeDAL: TSamlSsoCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  keyStore: Pick<
    TKeyStoreFactory,
    "setItemWithExpiry" | "setItemWithExpiryNX" | "getItemPrimary" | "deleteItem"
  >;
  ssoCeSessionService: Pick<TSsoCeSessionServiceFactory, "provisionAndIssueTokens">;
  allowInsecureUrls?: boolean;
};

export type TSamlSsoCeServiceFactory = ReturnType<typeof samlSsoCeServiceFactory>;

const formatPublicConfig = (row: TCeSamlConfigRow) => ({
  id: row.id,
  orgId: row.orgId,
  isActive: row.isActive,
  displayName: row.displayName,
  entryPoint: row.entryPoint,
  issuer: row.issuer,
  idpIssuer: row.idpIssuer,
  hasIdpCert: Boolean(row.encryptedIdpCert),
  certFingerprint: row.certFingerprint,
  certNotAfter: row.certNotAfter,
  emailAttribute: row.emailAttribute,
  firstNameAttribute: row.firstNameAttribute,
  lastNameAttribute: row.lastNameAttribute,
  groupsAttribute: row.groupsAttribute,
  allowedEmailDomains: row.allowedEmailDomains,
  manageGroupMemberships: row.manageGroupMemberships,
  allowIdpInitiated: row.allowIdpInitiated,
  wantAssertionsSigned: row.wantAssertionsSigned,
  enforceSso: Boolean(row.enforceSso),
  autoProvisionUsers: row.autoProvisionUsers ?? true,
  pruneRemovedGroupMemberships: row.pruneRemovedGroupMemberships ?? true,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

export const samlSsoCeServiceFactory = ({
  samlSsoCeDAL,
  orgPermissionService,
  kmsDataKeyService,
  keyStore,
  ssoCeSessionService,
  allowInsecureUrls = process.env.NODE_ENV !== "production" ||
    process.env.ALLOW_INSECURE_CE_SSO_URLS === "true"
}: TSamlSsoCeServiceDeps) => {
  const assertOrgSsoPerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Sso })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to ${action} SSO configuration`
      });
    }
  };

  const createRedisCacheProvider = (): CacheProvider => ({
    saveAsync: async (key: string, value: string): Promise<CacheItem | null> => {
      const createdAt = Date.now();
      await keyStore.setItemWithExpiry(
        `${SAML_REQ_KEY_PREFIX}${key}`,
        SAML_TTL_SECONDS,
        JSON.stringify({ value, createdAt })
      );
      return { value, createdAt };
    },
    getAsync: async (key: string): Promise<string | null> => {
      const raw = await keyStore.getItemPrimary(`${SAML_REQ_KEY_PREFIX}${key}`);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { value: string };
      return parsed.value;
    },
    removeAsync: async (key: string | null): Promise<string | null> => {
      if (!key) return null;
      const fullKey = `${SAML_REQ_KEY_PREFIX}${key}`;
      const raw = await keyStore.getItemPrimary(fullKey);
      await keyStore.deleteItem(fullKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { value: string };
      return parsed.value;
    }
  });

  const buildSamlClient = async (config: TCeSamlConfigRow, callbackUrl: string) => {
    const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
      orgId: config.orgId,
      type: KmsDataKey.Organization
    });
    const idpCert = decryptor({ cipherTextBlob: config.encryptedIdpCert }).toString("utf8");

    return new SAML({
      entryPoint: config.entryPoint,
      issuer: config.issuer,
      callbackUrl,
      idpCert,
      idpIssuer: config.idpIssuer || undefined,
      wantAssertionsSigned: config.wantAssertionsSigned,
      wantAuthnResponseSigned: !config.wantAssertionsSigned,
      validateInResponseTo: config.allowIdpInitiated
        ? ValidateInResponseTo.ifPresent
        : ValidateInResponseTo.always,
      cacheProvider: createRedisCacheProvider(),
      disableRequestedAuthnContext: true,
      acceptedClockSkewMs: 30_000
    });
  };

  const getConfig = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Read);
    const row = await samlSsoCeDAL.findByOrgId(actor.org.id);
    return row ? formatPublicConfig(row) : null;
  };

  const upsertConfig = async ({
    actor,
    isActive,
    displayName,
    entryPoint,
    issuer,
    idpIssuer,
    idpCert,
    emailAttribute,
    firstNameAttribute,
    lastNameAttribute,
    groupsAttribute,
    allowedEmailDomains,
    manageGroupMemberships,
    allowIdpInitiated,
    wantAssertionsSigned,
    enforceSso = false,
    autoProvisionUsers = true,
    pruneRemovedGroupMemberships = true
  }: {
    actor: TActorContext;
    isActive: boolean;
    displayName: string;
    entryPoint: string;
    issuer: string;
    idpIssuer?: string | null;
    idpCert?: string | null;
    emailAttribute: string;
    firstNameAttribute: string;
    lastNameAttribute: string;
    groupsAttribute: string;
    allowedEmailDomains?: string | null;
    manageGroupMemberships: boolean;
    allowIdpInitiated: boolean;
    wantAssertionsSigned: boolean;
    enforceSso?: boolean;
    autoProvisionUsers?: boolean;
    pruneRemovedGroupMemberships?: boolean;
  }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Edit);
    validateSamlConfigInput({ entryPoint, issuer, allowedEmailDomains }, allowInsecureUrls);

    const existing = await samlSsoCeDAL.findByOrgId(actor.org.id);
    let encryptedIdpCert: Buffer | undefined;
    let certFingerprint: string | null | undefined;
    let certNotAfter: Date | null | undefined;

    if (idpCert?.trim()) {
      const parsedCert = parseAndValidateIdpCert(idpCert);
      const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
        orgId: actor.org.id,
        type: KmsDataKey.Organization
      });
      encryptedIdpCert = encryptor({
        plainText: Buffer.from(parsedCert.normalizedPem, "utf8")
      }).cipherTextBlob;
      certFingerprint = parsedCert.fingerprint256;
      certNotAfter = parsedCert.notAfter;
    } else if (!existing) {
      throw new BadRequestError({ message: "IdP X.509 certificate (PEM) is required." });
    }

    const saved = await samlSsoCeDAL.upsert(actor.org.id, {
      isActive,
      displayName: displayName.trim() || "SAML SSO",
      entryPoint: entryPoint.trim(),
      issuer: issuer.trim(),
      idpIssuer: idpIssuer?.trim() || null,
      ...(encryptedIdpCert !== undefined
        ? { encryptedIdpCert, certFingerprint, certNotAfter }
        : {}),
      emailAttribute: emailAttribute.trim() || "email",
      firstNameAttribute: firstNameAttribute.trim() || "firstName",
      lastNameAttribute: lastNameAttribute.trim() || "lastName",
      groupsAttribute: groupsAttribute.trim() || "groups",
      allowedEmailDomains: allowedEmailDomains?.trim() || null,
      manageGroupMemberships,
      allowIdpInitiated,
      wantAssertionsSigned,
      enforceSso: normalizeEnforceSsoFlag({
        enforceSso,
        isActive,
        isConfigComplete: Boolean(entryPoint.trim() && issuer.trim()),
        providerLabel: "SAML 2.0"
      }),
      autoProvisionUsers,
      pruneRemovedGroupMemberships
    });

    return formatPublicConfig(saved);
  };

  const deleteConfig = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Delete);
    const deleted = await samlSsoCeDAL.deleteByOrgId(actor.org.id);
    if (!deleted) {
      throw new NotFoundError({ message: "CE SAML 2.0 SSO configuration not found." });
    }
    return { deleted: true };
  };

  const resolvePublicProvider = async ({
    orgSlug,
    domain
  }: {
    orgSlug?: string;
    domain?: string;
  }) => {
    if (orgSlug?.trim()) {
      const found = await samlSsoCeDAL.findByOrgSlug(orgSlug.trim());
      if (found && found.config.isActive) {
        return {
          enabled: true as const,
          orgSlug: found.orgSlug,
          displayName: found.config.displayName
        };
      }
    }
    if (domain?.trim()) {
      const found = await samlSsoCeDAL.findActiveByEmailDomain(domain.trim());
      if (found && found.config.isActive) {
        return {
          enabled: true as const,
          orgSlug: found.orgSlug,
          displayName: found.config.displayName
        };
      }
    }
    return { enabled: false as const, orgSlug: null, displayName: null };
  };

  const getSpMetadata = async ({
    orgSlug,
    acsUrl
  }: {
    orgSlug: string;
    acsUrl: string;
  }): Promise<string> => {
    const found = await samlSsoCeDAL.findByOrgSlug(orgSlug.trim());
    if (!found) {
      throw new NotFoundError({
        message: `SAML 2.0 configuration not found for organization '${orgSlug}'.`
      });
    }
    const saml = await buildSamlClient(found.config, acsUrl);
    return saml.generateServiceProviderMetadata(null);
  };

  const initiateLogin = async ({
    orgSlug,
    acsUrl,
    relayState
  }: {
    orgSlug: string;
    acsUrl: string;
    relayState?: string;
  }) => {
    const found = await samlSsoCeDAL.findByOrgSlug(orgSlug.trim());
    if (!found || !found.config.isActive) {
      throw new NotFoundError({
        message: `Active SAML 2.0 SSO configuration not found for organization '${orgSlug}'.`
      });
    }
    const saml = await buildSamlClient(found.config, acsUrl);
    const authorizeUrl = await saml.getAuthorizeUrlAsync(relayState ?? "", undefined, {});
    return { authorizeUrl };
  };

  const handleAcsCallback = async ({
    orgSlug,
    acsUrl,
    samlResponse,
    relayState,
    ip,
    userAgent
  }: {
    orgSlug: string;
    acsUrl: string;
    samlResponse: string;
    relayState?: string;
    ip: string;
    userAgent: string;
  }) => {
    const found = await samlSsoCeDAL.findByOrgSlug(orgSlug.trim());
    if (!found || !found.config.isActive) {
      throw new NotFoundError({
        message: `Active SAML 2.0 SSO configuration not found for organization '${orgSlug}'.`
      });
    }
    const { config } = found;
    const saml = await buildSamlClient(config, acsUrl);

    let profile: Record<string, unknown>;
    try {
      const validated = await saml.validatePostResponseAsync({
        SAMLResponse: samlResponse,
        ...(relayState ? { RelayState: relayState } : {})
      });
      if (!validated.profile) {
        throw new Error("SAML response did not contain a valid user profile.");
      }
      profile = validated.profile as unknown as Record<string, unknown>;
    } catch (err) {
      const detail = err instanceof Error ? err.message : "Invalid SAML response.";
      throw new BadRequestError({ message: `SAML assertion verification failed: ${detail}` });
    }

    const extracted = extractSamlProfileClaims(profile, {
      emailAttribute: config.emailAttribute,
      firstNameAttribute: config.firstNameAttribute,
      lastNameAttribute: config.lastNameAttribute,
      groupsAttribute: config.groupsAttribute
    });

    // Block assertion replay across both SP-initiated and IdP-initiated flows
    const replayToken =
      extracted.assertionId ||
      crypto.createHash("sha256").update(samlResponse).digest("hex");
    const replayStored = await keyStore.setItemWithExpiryNX(
      `${SAML_ASSERTION_KEY_PREFIX}${config.orgId}:${replayToken}`,
      SAML_TTL_SECONDS,
      "1"
    );
    if (!replayStored) {
      throw new BadRequestError({ message: "SAML assertion replay detected." });
    }

    if (!extracted.email || !extracted.email.includes("@")) {
      throw new BadRequestError({
        message: `SAML identity provider did not return a valid email in '${config.emailAttribute}' or NameID.`
      });
    }

    if (!isEmailDomainAllowed(extracted.email, config.allowedEmailDomains)) {
      throw new ForbiddenRequestError({
        message: `Email domain for '${extracted.email}' is not allowed by this organization's SAML policy.`
      });
    }

    const session = await ssoCeSessionService.provisionAndIssueTokens({
      orgId: config.orgId,
      email: extracted.email,
      firstName: extracted.firstName,
      lastName: extracted.lastName,
      groups: extracted.groups,
      manageGroupMemberships: config.manageGroupMemberships,
      authMethod: AuthMethod.OKTA_SAML,
      externalId: extracted.nameId ?? undefined,
      ip,
      userAgent
    });

    return {
      ...session,
      orgId: config.orgId,
      orgSlug: found.orgSlug
    };
  };

  return {
    getConfig,
    upsertConfig,
    deleteConfig,
    resolvePublicProvider,
    getSpMetadata,
    initiateLogin,
    handleAcsCallback
  };
};
