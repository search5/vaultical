import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it, vi } from "vitest";

import { TActorContext } from "@app/domains/lib/actor-context";
import {
  OrgPermissionActions,
  OrgPermissionSubjects,
  TOrgPermissionService
} from "@app/domains/platform/organizations/ce/module";
import { ActorType, AuthMethod, AuthMode } from "@app/lib/auth/actor-types";
import { BadRequestError, ForbiddenRequestError } from "@app/lib/errors";

import {
  TCeOAuth2ConfigRow,
  TCeOAuth2ConfigUpsertData,
  TOAuth2SsoCeDALFactory
} from "./oauth2-sso-ce-dal";
import { oauth2SsoCeServiceFactory } from "./oauth2-sso-ce-service";

const makeActor = (): TActorContext =>
  ({
    type: ActorType.USER,
    id: "user-1",
    org: { id: "org-1", name: "Acme", rootId: "org-1" },
    authMethod: AuthMethod.EMAIL,
    authMode: AuthMode.JWT
  }) as unknown as TActorContext;

const fullSsoPerm = {
  assert: ({ action, subject }: { action: OrgPermissionActions; subject: OrgPermissionSubjects }) => {
    const allowed =
      subject === OrgPermissionSubjects.Sso &&
      [OrgPermissionActions.Read, OrgPermissionActions.Edit, OrgPermissionActions.Delete].includes(action);
    if (!allowed) throw new Error("You do not have permission");
  }
} as unknown as Awaited<ReturnType<TOrgPermissionService["getOrgPermission"]>>;

const makeConfigRow = (overrides: Partial<TCeOAuth2ConfigRow> = {}): TCeOAuth2ConfigRow => ({
  id: "cfg-1",
  orgId: "org-1",
  protocolMode: "oidc",
  configurationType: "custom",
  isActive: true,
  displayName: "Corp OIDC",
  discoveryUrl: null,
  issuer: "https://idp.example.com",
  authorizationEndpoint: "https://idp.example.com/authorize",
  tokenEndpoint: "https://idp.example.com/token",
  userinfoEndpoint: "https://idp.example.com/userinfo",
  jwksUri: "https://idp.example.com/.well-known/jwks.json",
  clientId: "infisical-client",
  encryptedClientSecret: Buffer.from("enc:top-secret"),
  scopes: "openid email profile",
  emailClaim: "email",
  nameClaim: "name",
  groupsClaim: "groups",
  allowedEmailDomains: null,
  manageGroupMemberships: true,
  usePkce: true,
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  updatedAt: new Date("2026-01-01T00:00:00.000Z"),
  ...overrides
});

const makeMemoryKeyStore = () => {
  const store = new Map<string, string>();
  return {
    setItemWithExpiry: vi.fn(
      async (key: string, _ttl: string | number, value: string | number | Buffer) => {
        store.set(key, String(value));
        return "OK" as const;
      }
    ),
    getItemPrimary: vi.fn(async (key: string) => store.get(key) ?? null),
    deleteItem: vi.fn(async (key: string) => (store.delete(key) ? 1 : 0))
  };
};

describe("oauth2SsoCeService", () => {
  it("encrypts clientSecret on upsert and never returns plaintext secret", async () => {
    let stored: TCeOAuth2ConfigRow | null = null;
    const dal: TOAuth2SsoCeDALFactory = {
      findByOrgId: vi.fn(async () => stored),
      findByOrgSlug: vi.fn(async () => null),
      findActiveByEmailDomain: vi.fn(async () => null),
      upsert: vi.fn(async (_orgId: string, data: TCeOAuth2ConfigUpsertData) => {
        stored = makeConfigRow({
          ...data,
          encryptedClientSecret: data.encryptedClientSecret ?? null
        });
        return stored;
      }),
      deleteByOrgId: vi.fn(async () => true)
    };

    const service = oauth2SsoCeServiceFactory({
      oauth2SsoCeDAL: dal,
      orgPermissionService: { getOrgPermission: vi.fn().mockResolvedValue(fullSsoPerm) },
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: ({ plainText }: { plainText: Buffer }) => ({
            cipherTextBlob: Buffer.concat([Buffer.from("enc:"), plainText])
          }),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      keyStore: makeMemoryKeyStore(),
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
      allowInsecureUrls: false
    });

    const saved = await service.upsertConfig({
      actor: makeActor(),
      protocolMode: "oidc",
      configurationType: "discovery",
      isActive: true,
      displayName: "Corp SSO",
      discoveryUrl: "https://idp.example.com/.well-known/openid-configuration",
      clientId: "cid-1",
      clientSecret: "super-secret-value",
      scopes: "openid email profile",
      emailClaim: "email",
      nameClaim: "name",
      groupsClaim: "groups",
      manageGroupMemberships: false,
      usePkce: true
    });

    expect(saved.hasClientSecret).toBe(true);
    expect("clientSecret" in saved).toBe(false);
    expect("encryptedClientSecret" in saved).toBe(false);
  });

  it("verifies RS256 OIDC ID token, blocks replay, and provisions user with groups", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const pubJwk = await exportJWK(publicKey);
    pubJwk.kid = "k1";
    pubJwk.alg = "RS256";
    pubJwk.use = "sig";

    const config = makeConfigRow();
    const keyStore = makeMemoryKeyStore();
    const provisionAndIssueTokens = vi.fn().mockResolvedValue({
      user: { id: "u-1", email: "alice@example.com", firstName: "Alice", lastName: "Doe" },
      tokens: { access: "acc-jwt", refresh: "ref-jwt" }
    });

    let issuedNonce = "";
    const fetchFn = vi.fn(async (input: RequestInfo | URL) => {
      const url = input.toString();
      if (url === config.tokenEndpoint) {
        const idToken = await new SignJWT({
          email: "alice@example.com",
          name: "Alice Doe",
          groups: ["platform-eng"],
          nonce: issuedNonce
        })
          .setProtectedHeader({ alg: "RS256", kid: "k1" })
          .setIssuer(config.issuer!)
          .setAudience(config.clientId)
          .setSubject("sub-alice")
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(privateKey);

        return new Response(JSON.stringify({ access_token: "at-1", id_token: idToken }), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      if (url === config.jwksUri) {
        return new Response(JSON.stringify({ keys: [pubJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const dal: TOAuth2SsoCeDALFactory = {
      findByOrgId: vi.fn(async () => config),
      findByOrgSlug: vi.fn(async () => ({ config, orgSlug: "acme" })),
      findActiveByEmailDomain: vi.fn(async () => ({ config, orgSlug: "acme" })),
      upsert: vi.fn(),
      deleteByOrgId: vi.fn()
    };

    const service = oauth2SsoCeServiceFactory({
      oauth2SsoCeDAL: dal,
      orgPermissionService: { getOrgPermission: vi.fn().mockResolvedValue(fullSsoPerm) },
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: vi.fn(),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      keyStore,
      ssoCeSessionService: { provisionAndIssueTokens },
      allowInsecureUrls: false,
      fetchFn
    });

    const { authorizationUrl, state } = await service.initiateLogin({
      orgSlug: "acme",
      callbackUrl: "https://app.example.com/api/v1/ce/sso/oauth2/callback"
    });
    issuedNonce = new URL(authorizationUrl).searchParams.get("nonce") ?? "";
    expect(issuedNonce.length).toBeGreaterThan(10);

    const res = await service.handleCallback({
      code: "auth-code-123",
      state,
      ip: "127.0.0.1",
      userAgent: "Vitest"
    });

    expect(res.tokens.access).toBe("acc-jwt");
    expect(provisionAndIssueTokens).toHaveBeenCalledWith(
      expect.objectContaining({
        email: "alice@example.com",
        externalId: "sub-alice",
        groups: ["platform-eng"],
        manageGroupMemberships: true
      })
    );

    // Replay of the same state must fail
    await expect(
      service.handleCallback({
        code: "auth-code-123",
        state,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(BadRequestError);
  });

  it("supports pure OAuth 2.0 mode via UserInfo and enforces allowedEmailDomains", async () => {
    const config = makeConfigRow({
      protocolMode: "oauth2",
      jwksUri: null,
      issuer: null,
      allowedEmailDomains: "corp.example.com"
    });
    const keyStore = makeMemoryKeyStore();
    const provisionAndIssueTokens = vi.fn().mockResolvedValue({
      user: { id: "u-2", email: "bob@corp.example.com", firstName: "Bob", lastName: "Lee" },
      tokens: { access: "acc-2", refresh: "ref-2" }
    });

    let returnedEmail = "bob@corp.example.com";
    const fetchFn = vi.fn(async (input: RequestInfo | URL) => {
      const url = input.toString();
      if (url === config.tokenEndpoint) {
        return new Response(JSON.stringify({ access_token: "oauth-at-1" }), { status: 200 });
      }
      if (url === config.userinfoEndpoint) {
        return new Response(JSON.stringify({ email: returnedEmail, name: "Bob Lee" }), {
          status: 200
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const dal: TOAuth2SsoCeDALFactory = {
      findByOrgId: vi.fn(async () => config),
      findByOrgSlug: vi.fn(async () => ({ config, orgSlug: "acme" })),
      findActiveByEmailDomain: vi.fn(async () => ({ config, orgSlug: "acme" })),
      upsert: vi.fn(),
      deleteByOrgId: vi.fn()
    };

    const service = oauth2SsoCeServiceFactory({
      oauth2SsoCeDAL: dal,
      orgPermissionService: { getOrgPermission: vi.fn().mockResolvedValue(fullSsoPerm) },
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: vi.fn(),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      keyStore,
      ssoCeSessionService: { provisionAndIssueTokens },
      allowInsecureUrls: false,
      fetchFn
    });

    const init1 = await service.initiateLogin({
      orgSlug: "acme",
      callbackUrl: "https://app.example.com/api/v1/ce/sso/oauth2/callback"
    });
    const okRes = await service.handleCallback({
      code: "c1",
      state: init1.state,
      ip: "127.0.0.1",
      userAgent: "Vitest"
    });
    expect(okRes.user.email).toBe("bob@corp.example.com");

    returnedEmail = "intruder@evil.org";
    const init2 = await service.initiateLogin({
      orgSlug: "acme",
      callbackUrl: "https://app.example.com/api/v1/ce/sso/oauth2/callback"
    });
    await expect(
      service.handleCallback({
        code: "c2",
        state: init2.state,
        ip: "127.0.0.1",
        userAgent: "Vitest"
      })
    ).rejects.toThrow(ForbiddenRequestError);
  });

  it("rejects OIDC ID token with mismatched nonce or forged signature", async () => {
    const trustedPair = await generateKeyPair("RS256");
    const attackerPair = await generateKeyPair("RS256");
    const pubJwk = await exportJWK(trustedPair.publicKey);
    pubJwk.kid = "k1";
    pubJwk.alg = "RS256";
    pubJwk.use = "sig";

    const config = makeConfigRow();
    const keyStore = makeMemoryKeyStore();
    let mode: "bad-nonce" | "forged-sig" = "bad-nonce";

    const fetchFn = vi.fn(async (input: RequestInfo | URL) => {
      const url = input.toString();
      if (url === config.tokenEndpoint) {
        const signingKey = mode === "forged-sig" ? attackerPair.privateKey : trustedPair.privateKey;
        const idToken = await new SignJWT({
          email: "alice@example.com",
          nonce: mode === "bad-nonce" ? "wrong-nonce" : "unused"
        })
          .setProtectedHeader({ alg: "RS256", kid: "k1" })
          .setIssuer(config.issuer!)
          .setAudience(config.clientId)
          .setSubject("sub-alice")
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(signingKey);
        return new Response(JSON.stringify({ access_token: "at", id_token: idToken }), {
          status: 200
        });
      }
      if (url === config.jwksUri) {
        return new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const dal: TOAuth2SsoCeDALFactory = {
      findByOrgId: vi.fn(async () => config),
      findByOrgSlug: vi.fn(async () => ({ config, orgSlug: "acme" })),
      findActiveByEmailDomain: vi.fn(async () => ({ config, orgSlug: "acme" })),
      upsert: vi.fn(),
      deleteByOrgId: vi.fn()
    };

    const service = oauth2SsoCeServiceFactory({
      oauth2SsoCeDAL: dal,
      orgPermissionService: { getOrgPermission: vi.fn().mockResolvedValue(fullSsoPerm) },
      kmsDataKeyService: {
        createCipherPairWithDataKey: vi.fn().mockResolvedValue({
          encryptor: vi.fn(),
          decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) =>
            Buffer.from(cipherTextBlob.toString("utf8").replace(/^enc:/, ""))
        })
      },
      keyStore,
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
      allowInsecureUrls: false,
      fetchFn
    });

    const init1 = await service.initiateLogin({
      orgSlug: "acme",
      callbackUrl: "https://app.example.com/api/v1/ce/sso/oauth2/callback"
    });
    await expect(
      service.handleCallback({ code: "c1", state: init1.state, ip: "127.0.0.1", userAgent: "Vitest" })
    ).rejects.toThrow(BadRequestError);

    mode = "forged-sig";
    const init2 = await service.initiateLogin({
      orgSlug: "acme",
      callbackUrl: "https://app.example.com/api/v1/ce/sso/oauth2/callback"
    });
    await expect(
      service.handleCallback({ code: "c2", state: init2.state, ip: "127.0.0.1", userAgent: "Vitest" })
    ).rejects.toThrow(BadRequestError);
  });
});
