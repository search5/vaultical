import { describe, expect, it, vi } from "vitest";

import { TDbClient } from "@app/db";
import { AuthMethod } from "@app/lib/auth/actor-types";
import { ForbiddenRequestError } from "@app/lib/errors";
import { UserAliasType } from "@app/services/user-alias/user-alias-types";

const fns = vi.hoisted(() => ({
  resolveUsersBySsoExternalId: vi.fn(),
  adoptProvisionedShadowUser: vi.fn(),
  syncSsoUserProfile: vi.fn(async ({ user }: { user: unknown }) => user)
}));

vi.mock("@app/services/user-alias/user-alias-fns", () => ({
  ...fns,
  ORG_SCOPED_USER_ALIAS_TYPES: ["oidc", "saml", "ldap"]
}));

vi.mock("@app/ee/services/email-domain/email-domain-fns", () => ({
  verifyEmailDomainOwnership: vi.fn().mockResolvedValue(undefined)
}));

vi.mock("@app/lib/logger", () => ({ logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

// eslint-disable-next-line import/first
import { ssoCeSessionServiceFactory } from "./sso-ce-session-service";

const EXISTING = {
  id: "user-1",
  email: "a@corp.com",
  username: "a@corp.com",
  firstName: "A",
  lastName: "B",
  isAccepted: true,
  isEmailVerified: true,
  authMethods: ["oidc"]
};

const build = (opts: { userByEmail?: unknown; authEnforced?: boolean; membership?: boolean } = {}) => {
  const inserts: string[] = [];
  const firstFor = (table: string) => {
    if (table === "organizations") return { authEnforced: opts.authEnforced ?? false };
    return opts.membership === false ? null : { id: "m-1" };
  };
  const tx = vi.fn((table: string) => ({
    whereRaw: vi.fn().mockReturnValue({ first: vi.fn().mockResolvedValue(opts.userByEmail ?? null) }),
    where: vi.fn().mockReturnValue({
      first: vi.fn().mockResolvedValue(firstFor(table)),
      select: vi.fn().mockResolvedValue([]),
      update: vi.fn().mockReturnValue({ returning: vi.fn().mockResolvedValue([EXISTING]) })
    }),
    insert: vi.fn().mockImplementation((payload: Record<string, unknown>) => {
      inserts.push(table);
      return { returning: vi.fn().mockResolvedValue([{ id: "new-1", ...payload }]) };
    })
  }));
  const db = {
    transaction: vi.fn(async (fn: (t: unknown) => Promise<unknown>) => fn(tx))
  } as unknown as TDbClient;
  const userAliasDAL = {
    findOne: vi.fn().mockResolvedValue(null),
    create: vi.fn().mockImplementation(async (data: Record<string, unknown>) => ({ id: "alias-1", ...data })),
    updateById: vi.fn()
  };
  const service = ssoCeSessionServiceFactory({
    db,
    generateUserTokens: vi.fn().mockResolvedValue({ access: "a", refresh: "r" }),
    userDAL: { findOne: vi.fn(), updateById: vi.fn(), transaction: vi.fn() } as never,
    userAliasDAL: userAliasDAL as never,
    orgDAL: { findMembership: vi.fn(), find: vi.fn() } as never,
    emailDomainDAL: { findOne: vi.fn() } as never,
    auditLogService: { createAuditLog: vi.fn() } as never
  });
  return { service, inserts, userAliasDAL };
};

const login = (service: ReturnType<typeof build>["service"], extra: Record<string, unknown> = {}) =>
  service.provisionAndIssueTokens({
    orgId: "org-1",
    email: "a@corp.com",
    authMethod: AuthMethod.OIDC,
    externalId: "sub-123",
    ip: "1.1.1.1",
    userAgent: "t",
    ...extra
  });

describe("sso session identity resolution", () => {
  it("resolves by alias only after the email lookup misses, and signs the aliased user in", async () => {
    fns.resolveUsersBySsoExternalId.mockResolvedValueOnce({
      resolved: new Map([["sub-123", EXISTING]]),
      ambiguousIdentifiers: []
    });
    const { service, inserts } = build();
    const result = await login(service);
    expect(result.user.id).toBe("user-1");
    expect(inserts).not.toContain("users");
    expect(fns.adoptProvisionedShadowUser).not.toHaveBeenCalled();
  });

  it("does not consult aliases when the email already identifies the user", async () => {
    fns.resolveUsersBySsoExternalId.mockClear();
    const { service } = build({ userByEmail: EXISTING });
    await login(service);
    expect(fns.resolveUsersBySsoExternalId).not.toHaveBeenCalled();
  });

  it("refuses to guess between two accounts that share an alias", async () => {
    fns.resolveUsersBySsoExternalId.mockResolvedValueOnce({ resolved: new Map(), ambiguousIdentifiers: ["sub-123"] });
    const { service, inserts } = build();
    await expect(login(service)).rejects.toThrow(ForbiddenRequestError);
    expect(inserts).not.toContain("users");
  });

  it("adopts a provisioned placeholder for OIDC when nothing else matches", async () => {
    fns.resolveUsersBySsoExternalId.mockResolvedValueOnce({ resolved: new Map(), ambiguousIdentifiers: [] });
    fns.adoptProvisionedShadowUser.mockResolvedValueOnce({ user: EXISTING, adoptedFromUsername: "sub-123" });
    const { service, inserts } = build();
    const result = await login(service);
    expect(result.user.id).toBe("user-1");
    expect(inserts).not.toContain("users");
  });

  it("never adopts a placeholder for SAML or LDAP", async () => {
    fns.adoptProvisionedShadowUser.mockClear();
    fns.resolveUsersBySsoExternalId.mockResolvedValue({ resolved: new Map(), ambiguousIdentifiers: [] });
    const { service } = build();
    await login(service, { authMethod: AuthMethod.OKTA_SAML });
    await login(service, { authMethod: AuthMethod.LDAP });
    expect(fns.adoptProvisionedShadowUser).not.toHaveBeenCalled();
  });

  it("stores the IdP identifier as an alias of the matching type on first login", async () => {
    fns.resolveUsersBySsoExternalId.mockResolvedValue({ resolved: new Map(), ambiguousIdentifiers: [] });
    fns.adoptProvisionedShadowUser.mockResolvedValue(null);
    const { service, userAliasDAL } = build({ userByEmail: EXISTING });
    await login(service);
    expect(userAliasDAL.create).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: "user-1",
        orgId: "org-1",
        aliasType: UserAliasType.OIDC,
        externalId: "sub-123",
        isEmailVerified: true
      }),
      expect.anything()
    );
  });

  it("does not duplicate an alias that already exists", async () => {
    const { service, userAliasDAL } = build({ userByEmail: EXISTING });
    userAliasDAL.findOne.mockResolvedValueOnce({ id: "alias-9", isEmailVerified: true });
    await login(service);
    expect(userAliasDAL.create).not.toHaveBeenCalled();
  });

  it("syncs the profile after the transaction, as authoritative only when SSO is enforced", async () => {
    fns.syncSsoUserProfile.mockClear();
    const enforced = build({ userByEmail: EXISTING, authEnforced: true });
    await login(enforced.service, { firstName: "New" });
    expect(fns.syncSsoUserProfile).toHaveBeenCalledWith(
      expect.objectContaining({ isIdpAuthoritative: true, assertedFirstName: "New", orgId: "org-1" })
    );

    fns.syncSsoUserProfile.mockClear();
    const open = build({ userByEmail: EXISTING, authEnforced: false });
    await login(open.service);
    expect(fns.syncSsoUserProfile).toHaveBeenCalledWith(expect.objectContaining({ isIdpAuthoritative: false }));
  });

  it("never fails the login when the profile sync throws", async () => {
    fns.syncSsoUserProfile.mockRejectedValueOnce(new Error("boom"));
    const { service } = build({ userByEmail: EXISTING });
    await expect(login(service)).resolves.toMatchObject({ user: { id: "user-1" } });
  });
});
