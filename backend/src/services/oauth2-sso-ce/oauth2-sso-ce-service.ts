import { createLocalJWKSet, createRemoteJWKSet, JSONWebKeySet, jwtVerify } from "jose";

import { TActorContext } from "@app/domains/lib/actor-context";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { TKeyStoreFactory } from "@app/keystore/keystore";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError, NotFoundError } from "@app/lib/errors";
import { KmsDataKey, TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import { splitFullName, TSsoCeSessionServiceFactory } from "@app/services/sso-ce/sso-ce-session-service";

import { normalizeEnforceSsoFlag } from "../sso-ce/sso-ce-policy-fns";
import { TCeOAuth2ConfigRow, TOAuth2SsoCeDALFactory } from "./oauth2-sso-ce-dal";
import {
  buildAuthorizationUrl,
  extractClaimValue,
  extractGroupsClaim,
  generatePkcePair,
  generateRandomToken,
  isEmailDomainAllowed,
  TCeOAuth2ConfigurationType,
  TCeOAuth2ProtocolMode,
  validateEndpointUrl,
  validateOAuth2ConfigInput
} from "./oauth2-sso-ce-fns";

const STATE_KEY_PREFIX = "ce:oauth2:state:";
const STATE_TTL_SECONDS = 600;

export type TDiscoveryDocument = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
};

type TOAuth2StatePayload = {
  orgId: string;
  orgSlug: string;
  nonce?: string;
  codeVerifier?: string;
  callbackUrl: string;
};

type TFetchFn = typeof fetch;

type TOAuth2SsoCeServiceDeps = {
  oauth2SsoCeDAL: TOAuth2SsoCeDALFactory;
  orgPermissionService: Pick<TOrgPermissionService, "getOrgPermission">;
  kmsDataKeyService: Pick<TKmsDataKeyService, "createCipherPairWithDataKey">;
  keyStore: Pick<TKeyStoreFactory, "setItemWithExpiry" | "getItemPrimary" | "deleteItem">;
  ssoCeSessionService: Pick<TSsoCeSessionServiceFactory, "provisionAndIssueTokens">;
  allowInsecureUrls?: boolean;
  fetchFn?: TFetchFn;
};

export type TOAuth2SsoCeServiceFactory = ReturnType<typeof oauth2SsoCeServiceFactory>;

const formatPublicConfig = (row: TCeOAuth2ConfigRow) => ({
  id: row.id,
  orgId: row.orgId,
  protocolMode: row.protocolMode,
  configurationType: row.configurationType,
  isActive: row.isActive,
  displayName: row.displayName,
  discoveryUrl: row.discoveryUrl,
  issuer: row.issuer,
  authorizationEndpoint: row.authorizationEndpoint,
  tokenEndpoint: row.tokenEndpoint,
  userinfoEndpoint: row.userinfoEndpoint,
  jwksUri: row.jwksUri,
  clientId: row.clientId,
  hasClientSecret: Boolean(row.encryptedClientSecret),
  scopes: row.scopes,
  emailClaim: row.emailClaim,
  nameClaim: row.nameClaim,
  groupsClaim: row.groupsClaim,
  allowedEmailDomains: row.allowedEmailDomains,
  manageGroupMemberships: row.manageGroupMemberships,
  usePkce: row.usePkce,
  enforceSso: Boolean(row.enforceSso),
  autoProvisionUsers: row.autoProvisionUsers ?? true,
  pruneRemovedGroupMemberships: row.pruneRemovedGroupMemberships ?? true,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

export const oauth2SsoCeServiceFactory = ({
  oauth2SsoCeDAL,
  orgPermissionService,
  kmsDataKeyService,
  keyStore,
  ssoCeSessionService,
  allowInsecureUrls = process.env.NODE_ENV !== "production" ||
    process.env.ALLOW_INSECURE_CE_SSO_URLS === "true",
  fetchFn = fetch
}: TOAuth2SsoCeServiceDeps) => {
  const assertOrgSsoPerm = async (actor: TActorContext, action: OrgPermissionActions) => {
    const permission = await orgPermissionService.getOrgPermission({ actor });
    if (!permission.can({ action, subject: OrgPermissionSubjects.Sso })) {
      throw new ForbiddenRequestError({
        message: `You do not have permission to ${action} SSO configuration`
      });
    }
  };

  const fetchDiscoveryDocument = async (discoveryUrl: string): Promise<TDiscoveryDocument> => {
    const validatedUrl = validateEndpointUrl(discoveryUrl, "discoveryUrl", allowInsecureUrls);
    let response: Response;
    try {
      response = await fetchFn(validatedUrl, {
        headers: { Accept: "application/json" }
      });
    } catch {
      throw new BadRequestError({
        message: `Failed to reach OIDC discovery endpoint '${validatedUrl}'.`
      });
    }

    if (!response.ok) {
      throw new BadRequestError({
        message: `OIDC discovery endpoint returned HTTP ${response.status}.`
      });
    }

    const doc = (await response.json()) as Partial<TDiscoveryDocument>;
    if (!doc.issuer || !doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new BadRequestError({
        message:
          "OIDC discovery document is missing required fields (issuer, authorization_endpoint, token_endpoint, jwks_uri)."
      });
    }

    validateEndpointUrl(doc.authorization_endpoint, "authorization_endpoint", allowInsecureUrls);
    validateEndpointUrl(doc.token_endpoint, "token_endpoint", allowInsecureUrls);
    validateEndpointUrl(doc.jwks_uri, "jwks_uri", allowInsecureUrls);
    if (doc.userinfo_endpoint) {
      validateEndpointUrl(doc.userinfo_endpoint, "userinfo_endpoint", allowInsecureUrls);
    }

    return doc as TDiscoveryDocument;
  };

  const resolveEndpoints = async (config: TCeOAuth2ConfigRow) => {
    if (config.protocolMode === "oidc" && config.configurationType === "discovery") {
      if (!config.discoveryUrl) {
        throw new BadRequestError({ message: "OIDC discovery URL is not configured." });
      }
      const doc = await fetchDiscoveryDocument(config.discoveryUrl);
      return {
        issuer: doc.issuer,
        authorizationEndpoint: doc.authorization_endpoint,
        tokenEndpoint: doc.token_endpoint,
        userinfoEndpoint: doc.userinfo_endpoint ?? config.userinfoEndpoint ?? null,
        jwksUri: doc.jwks_uri
      };
    }

    return {
      issuer: config.issuer,
      authorizationEndpoint: config.authorizationEndpoint ?? "",
      tokenEndpoint: config.tokenEndpoint ?? "",
      userinfoEndpoint: config.userinfoEndpoint,
      jwksUri: config.jwksUri
    };
  };

  const getConfig = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Read);
    const row = await oauth2SsoCeDAL.findByOrgId(actor.org.id);
    return row ? formatPublicConfig(row) : null;
  };

  const upsertConfig = async ({
    actor,
    protocolMode,
    configurationType,
    isActive,
    displayName,
    discoveryUrl,
    issuer,
    authorizationEndpoint,
    tokenEndpoint,
    userinfoEndpoint,
    jwksUri,
    clientId,
    clientSecret,
    scopes,
    emailClaim,
    nameClaim,
    groupsClaim,
    allowedEmailDomains,
    manageGroupMemberships,
    usePkce,
    enforceSso = false,
    autoProvisionUsers = true,
    pruneRemovedGroupMemberships = true
  }: {
    actor: TActorContext;
    protocolMode: TCeOAuth2ProtocolMode;
    configurationType: TCeOAuth2ConfigurationType;
    isActive: boolean;
    displayName: string;
    discoveryUrl?: string | null;
    issuer?: string | null;
    authorizationEndpoint?: string | null;
    tokenEndpoint?: string | null;
    userinfoEndpoint?: string | null;
    jwksUri?: string | null;
    clientId: string;
    clientSecret?: string | null;
    scopes: string;
    emailClaim: string;
    nameClaim: string;
    groupsClaim: string;
    allowedEmailDomains?: string | null;
    manageGroupMemberships: boolean;
    usePkce: boolean;
    enforceSso?: boolean;
    autoProvisionUsers?: boolean;
    pruneRemovedGroupMemberships?: boolean;
  }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Edit);
    validateOAuth2ConfigInput(
      {
        protocolMode,
        configurationType,
        discoveryUrl,
        issuer,
        authorizationEndpoint,
        tokenEndpoint,
        userinfoEndpoint,
        jwksUri,
        clientId,
        scopes,
        allowedEmailDomains
      },
      allowInsecureUrls
    );

    let encryptedClientSecret: Buffer | null | undefined;
    if (clientSecret !== undefined) {
      if (clientSecret === null || clientSecret.trim() === "") {
        encryptedClientSecret = null;
      } else {
        const { encryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
          orgId: actor.org.id,
          type: KmsDataKey.Organization
        });
        encryptedClientSecret = encryptor({
          plainText: Buffer.from(clientSecret.trim(), "utf8")
        }).cipherTextBlob;
      }
    }

    const saved = await oauth2SsoCeDAL.upsert(actor.org.id, {
      protocolMode,
      configurationType,
      isActive,
      displayName: displayName.trim() || "SSO",
      discoveryUrl: discoveryUrl?.trim() || null,
      issuer: issuer?.trim() || null,
      authorizationEndpoint: authorizationEndpoint?.trim() || null,
      tokenEndpoint: tokenEndpoint?.trim() || null,
      userinfoEndpoint: userinfoEndpoint?.trim() || null,
      jwksUri: jwksUri?.trim() || null,
      clientId: clientId.trim(),
      ...(encryptedClientSecret !== undefined ? { encryptedClientSecret } : {}),
      scopes: scopes.trim() || (protocolMode === "oidc" ? "openid email profile" : "email profile"),
      emailClaim: emailClaim.trim() || "email",
      nameClaim: nameClaim.trim() || "name",
      groupsClaim: groupsClaim.trim() || "groups",
      allowedEmailDomains: allowedEmailDomains?.trim() || null,
      manageGroupMemberships,
      usePkce,
      enforceSso: normalizeEnforceSsoFlag({
        enforceSso,
        isActive,
        isConfigComplete: Boolean(clientId.trim()),
        providerLabel: "OAuth 2.0 / OIDC"
      }),
      autoProvisionUsers,
      pruneRemovedGroupMemberships
    });

    return formatPublicConfig(saved);
  };

  const deleteConfig = async ({ actor }: { actor: TActorContext }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Delete);
    const deleted = await oauth2SsoCeDAL.deleteByOrgId(actor.org.id);
    if (!deleted) {
      throw new NotFoundError({ message: "CE OAuth 2.0 / OIDC SSO configuration not found." });
    }
    return { deleted: true };
  };

  const testDiscovery = async ({
    actor,
    discoveryUrl
  }: {
    actor: TActorContext;
    discoveryUrl: string;
  }) => {
    await assertOrgSsoPerm(actor, OrgPermissionActions.Read);
    const doc = await fetchDiscoveryDocument(discoveryUrl);
    return {
      issuer: doc.issuer,
      authorizationEndpoint: doc.authorization_endpoint,
      tokenEndpoint: doc.token_endpoint,
      userinfoEndpoint: doc.userinfo_endpoint ?? null,
      jwksUri: doc.jwks_uri
    };
  };

  const getPublicProvider = async ({ orgSlug }: { orgSlug: string }) => {
    const found = await oauth2SsoCeDAL.findByOrgSlug(orgSlug.trim());
    if (!found || !found.config.isActive) {
      return { enabled: false as const, displayName: null, protocolMode: null };
    }
    return {
      enabled: true as const,
      displayName: found.config.displayName,
      protocolMode: found.config.protocolMode
    };
  };

  const resolvePublicProvider = async ({
    orgSlug,
    domain
  }: {
    orgSlug?: string;
    domain?: string;
  }) => {
    if (orgSlug?.trim()) {
      const found = await oauth2SsoCeDAL.findByOrgSlug(orgSlug.trim());
      if (found && found.config.isActive) {
        return {
          enabled: true as const,
          orgSlug: found.orgSlug,
          displayName: found.config.displayName,
          protocolMode: found.config.protocolMode
        };
      }
    }
    if (domain?.trim()) {
      const found = await oauth2SsoCeDAL.findActiveByEmailDomain(domain.trim());
      if (found && found.config.isActive) {
        return {
          enabled: true as const,
          orgSlug: found.orgSlug,
          displayName: found.config.displayName,
          protocolMode: found.config.protocolMode
        };
      }
    }
    return { enabled: false as const, orgSlug: null, displayName: null, protocolMode: null };
  };

  const initiateLogin = async ({
    orgSlug,
    callbackUrl
  }: {
    orgSlug: string;
    callbackUrl: string;
  }) => {
    const found = await oauth2SsoCeDAL.findByOrgSlug(orgSlug.trim());
    if (!found || !found.config.isActive) {
      throw new NotFoundError({
        message: `Active OAuth 2.0 / OIDC SSO configuration not found for organization '${orgSlug}'.`
      });
    }

    const { config } = found;
    const endpoints = await resolveEndpoints(config);
    if (!endpoints.authorizationEndpoint) {
      throw new BadRequestError({ message: "Authorization endpoint is not configured." });
    }

    const state = generateRandomToken(32);
    const nonce = config.protocolMode === "oidc" ? generateRandomToken(24) : undefined;
    const pkce = config.usePkce ? generatePkcePair() : undefined;

    const statePayload: TOAuth2StatePayload = {
      orgId: config.orgId,
      orgSlug: found.orgSlug,
      nonce,
      codeVerifier: pkce?.codeVerifier,
      callbackUrl
    };

    await keyStore.setItemWithExpiry(
      `${STATE_KEY_PREFIX}${state}`,
      STATE_TTL_SECONDS,
      JSON.stringify(statePayload)
    );

    const authorizationUrl = buildAuthorizationUrl({
      authorizationEndpoint: endpoints.authorizationEndpoint,
      clientId: config.clientId,
      redirectUri: callbackUrl,
      scopes: config.scopes,
      state,
      nonce,
      codeChallenge: pkce?.codeChallenge
    });

    return { authorizationUrl, state };
  };

  const verifyOidcIdToken = async ({
    idToken,
    jwksUri,
    issuer,
    clientId,
    expectedNonce
  }: {
    idToken: string;
    jwksUri: string;
    issuer: string;
    clientId: string;
    expectedNonce?: string;
  }): Promise<Record<string, unknown>> => {
    let keySet: ReturnType<typeof createLocalJWKSet> | ReturnType<typeof createRemoteJWKSet>;
    if (fetchFn !== fetch) {
      const jwksRes = await fetchFn(jwksUri, { headers: { Accept: "application/json" } });
      if (!jwksRes.ok) {
        throw new BadRequestError({ message: `Failed to fetch JWKS (HTTP ${jwksRes.status}).` });
      }
      const jwksJson = (await jwksRes.json()) as JSONWebKeySet;
      keySet = createLocalJWKSet(jwksJson);
    } else {
      keySet = createRemoteJWKSet(new URL(jwksUri));
    }

    let payload: Record<string, unknown>;
    try {
      const verified = await jwtVerify(idToken, keySet, {
        issuer,
        audience: clientId
      });
      payload = verified.payload as Record<string, unknown>;
    } catch (err) {
      const detail = err instanceof Error ? err.message : "Invalid token signature or claims.";
      throw new BadRequestError({ message: `OIDC ID token verification failed: ${detail}` });
    }

    if (expectedNonce && payload.nonce !== expectedNonce) {
      throw new BadRequestError({ message: "OIDC ID token nonce mismatch." });
    }

    return payload;
  };

  const fetchUserInfo = async (
    userinfoEndpoint: string,
    accessToken: string
  ): Promise<Record<string, unknown>> => {
    const res = await fetchFn(userinfoEndpoint, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json"
      }
    });
    if (!res.ok) {
      throw new BadRequestError({
        message: `OAuth 2.0 UserInfo endpoint returned HTTP ${res.status}.`
      });
    }
    return (await res.json()) as Record<string, unknown>;
  };

  const handleCallback = async ({
    code,
    state,
    ip,
    userAgent
  }: {
    code: string;
    state: string;
    ip: string;
    userAgent: string;
  }) => {
    const stateKey = `${STATE_KEY_PREFIX}${state}`;
    const rawState = await keyStore.getItemPrimary(stateKey);
    if (!rawState) {
      throw new BadRequestError({ message: "Invalid or expired SSO state parameter." });
    }
    await keyStore.deleteItem(stateKey);

    const statePayload = JSON.parse(rawState) as TOAuth2StatePayload;
    const config = await oauth2SsoCeDAL.findByOrgId(statePayload.orgId);
    if (!config || !config.isActive) {
      throw new NotFoundError({ message: "Active SSO configuration not found for this organization." });
    }

    const endpoints = await resolveEndpoints(config);
    if (!endpoints.tokenEndpoint) {
      throw new BadRequestError({ message: "Token endpoint is not configured." });
    }

    let clientSecret: string | undefined;
    if (config.encryptedClientSecret) {
      const { decryptor } = await kmsDataKeyService.createCipherPairWithDataKey({
        orgId: config.orgId,
        type: KmsDataKey.Organization
      });
      clientSecret = decryptor({ cipherTextBlob: config.encryptedClientSecret }).toString("utf8");
    }

    const tokenBody = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: statePayload.callbackUrl,
      client_id: config.clientId
    });
    if (clientSecret) {
      tokenBody.set("client_secret", clientSecret);
    }
    if (statePayload.codeVerifier) {
      tokenBody.set("code_verifier", statePayload.codeVerifier);
    }

    const tokenRes = await fetchFn(endpoints.tokenEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      },
      body: tokenBody.toString()
    });

    if (!tokenRes.ok) {
      throw new BadRequestError({
        message: `Identity provider token exchange failed (HTTP ${tokenRes.status}).`
      });
    }

    const tokenJson = (await tokenRes.json()) as {
      access_token?: string;
      id_token?: string;
    };

    let claims: Record<string, unknown> = {};
    if (config.protocolMode === "oidc") {
      if (!tokenJson.id_token) {
        throw new BadRequestError({ message: "OIDC token response did not include an id_token." });
      }
      if (!endpoints.jwksUri || !endpoints.issuer) {
        throw new BadRequestError({ message: "OIDC issuer and JWKS URI are required." });
      }
      claims = await verifyOidcIdToken({
        idToken: tokenJson.id_token,
        jwksUri: endpoints.jwksUri,
        issuer: endpoints.issuer,
        clientId: config.clientId,
        expectedNonce: statePayload.nonce
      });

      const hasEmail = Boolean(extractClaimValue(claims, config.emailClaim));
      const hasName = Boolean(extractClaimValue(claims, config.nameClaim));
      const needsGroups =
        config.manageGroupMemberships && extractGroupsClaim(claims, config.groupsClaim).length === 0;
      if ((!hasEmail || !hasName || needsGroups) && endpoints.userinfoEndpoint && tokenJson.access_token) {
        const userinfo = await fetchUserInfo(endpoints.userinfoEndpoint, tokenJson.access_token);
        claims = { ...userinfo, ...claims };
      }
    } else {
      if (!tokenJson.access_token) {
        throw new BadRequestError({
          message: "OAuth 2.0 token response did not include an access_token."
        });
      }
      if (!endpoints.userinfoEndpoint) {
        throw new BadRequestError({ message: "OAuth 2.0 UserInfo endpoint is not configured." });
      }
      claims = await fetchUserInfo(endpoints.userinfoEndpoint, tokenJson.access_token);
    }

    const rawEmail = extractClaimValue(claims, config.emailClaim);
    const email = typeof rawEmail === "string" ? rawEmail.trim().toLowerCase() : "";
    if (!email || !email.includes("@")) {
      throw new BadRequestError({
        message: `Identity provider did not return a valid email in claim '${config.emailClaim}'.`
      });
    }

    if (!isEmailDomainAllowed(email, config.allowedEmailDomains)) {
      throw new ForbiddenRequestError({
        message: `Email domain for '${email}' is not allowed by this organization's SSO policy.`
      });
    }

    const rawName = extractClaimValue(claims, config.nameClaim);
    const { firstName, lastName } = splitFullName(typeof rawName === "string" ? rawName : "");
    const groups = extractGroupsClaim(claims, config.groupsClaim);

    const session = await ssoCeSessionService.provisionAndIssueTokens({
      orgId: config.orgId,
      email,
      firstName:
        firstName || (typeof claims.given_name === "string" ? claims.given_name : undefined),
      lastName:
        lastName || (typeof claims.family_name === "string" ? claims.family_name : undefined),
      groups,
      manageGroupMemberships: config.manageGroupMemberships,
      authMethod: AuthMethod.OIDC,
      externalId: typeof claims.sub === "string" && claims.sub.trim() ? claims.sub.trim() : undefined,
      ip,
      userAgent
    });

    return {
      ...session,
      orgId: config.orgId,
      orgSlug: statePayload.orgSlug,
      protocolMode: config.protocolMode
    };
  };

  return {
    getConfig,
    upsertConfig,
    deleteConfig,
    testDiscovery,
    getPublicProvider,
    resolvePublicProvider,
    initiateLogin,
    handleCallback
  };
};
