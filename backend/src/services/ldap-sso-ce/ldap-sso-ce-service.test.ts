import { describe, expect, it, vi } from "vitest";

import { TActorContext } from "@app/domains/lib/actor-context";
import { AuthMethod } from "@app/lib/auth/actor-types";

import { TCeLdapConfigUpsertData, TLdapSsoCeDALFactory } from "./ldap-sso-ce-dal";
import { ldapSsoCeServiceFactory } from "./ldap-sso-ce-service";
import { TCeLdapConfigRow, TLdapClientAdapter, TLdapSearchEntry } from "./ldap-sso-ce-types";

const makeActor = (orgId = "org-1"): TActorContext =>
  ({
    type: "user",
    id: "user-admin",
    org: { id: orgId },
    authMethod: AuthMethod.EMAIL
  }) as unknown as TActorContext;

const makeKmsService = () => ({
  createCipherPairWithDataKey: vi.fn().mockResolvedValue({
    encryptor: ({ plainText }: { plainText: Buffer }) => ({
      cipherTextBlob: Buffer.concat([Buffer.from("ENC:"), plainText])
    }),
    decryptor: ({ cipherTextBlob }: { cipherTextBlob: Buffer }) => {
      const str = cipherTextBlob.toString("utf8");
      return Buffer.from(str.replace(/^ENC:/, ""), "utf8");
    }
  })
});

const makeOrgPermissionService = (allowed = true) => ({
  getOrgPermission: vi.fn().mockResolvedValue({
    assert: vi.fn(() => {
      if (!allowed) throw new Error("You do not have permission");
    })
  })
});

const makeStoredRow = (overrides: Partial<TCeLdapConfigRow> = {}): TCeLdapConfigRow => ({
  id: "cfg-1",
  orgId: "org-1",
  isActive: true,
  url: "ldap://127.0.0.1:1389",
  bindDN: "cn=readonly,dc=example,dc=com",
  encryptedBindPass: Buffer.from("ENC:service-secret", "utf8"),
  searchBase: "ou=users,dc=example,dc=com",
  searchFilter: "(uid={{username}})",
  uniqueUserAttribute: "uid",
  emailAttribute: "mail",
  firstNameAttribute: "givenName",
  lastNameAttribute: "sn",
  groupSearchBase: "ou=groups,dc=example,dc=com",
  groupSearchFilter: "(|(member={{dn}})(memberUid={{username}}))",
  groupNameAttribute: "cn",
  caCert: null,
  tlsRejectUnauthorized: true,
  allowedEmailDomains: ["example.com"],
  autoProvisionUsers: true,
  manageGroupMemberships: true,
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  updatedAt: new Date("2026-01-01T00:00:00.000Z"),
  ...overrides
});

describe("ldap-sso-ce-service", () => {
  it("encrypts bindPass on create and preserves it when omitted on update", async () => {
    let stored: TCeLdapConfigRow | null = null;
    const dal = {
      findByOrgId: vi.fn(async () => stored),
      findActiveByOrgSlug: vi.fn(),
      upsertByOrgId: vi.fn(async (orgId: string, data: TCeLdapConfigUpsertData) => {
        stored = makeStoredRow({
          orgId,
          ...data,
          encryptedBindPass: data.encryptedBindPass ?? stored!.encryptedBindPass
        });
        return stored;
      }),
      deleteByOrgId: vi.fn(async () => {
        const had = Boolean(stored);
        stored = null;
        return had;
      })
    } as unknown as TLdapSsoCeDALFactory;

    const service = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: dal,
      orgPermissionService: makeOrgPermissionService(true),
      kmsDataKeyService: makeKmsService(),
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() }
    });

    const created = await service.upsertConfig(makeActor(), {
      isActive: true,
      url: "ldap://ldap.example.com:389",
      bindDN: "cn=svc,dc=example,dc=com",
      bindPass: "super-secret",
      searchBase: "ou=users,dc=example,dc=com"
    });
    expect(created.hasBindPass).toBe(true);
    expect("encryptedBindPass" in created).toBe(false);
    expect(stored!.encryptedBindPass.toString("utf8")).toBe("ENC:super-secret");

    await service.upsertConfig(makeActor(), {
      isActive: false,
      url: "ldap://ldap.example.com:389",
      bindDN: "cn=svc,dc=example,dc=com",
      searchBase: "ou=users,dc=example,dc=com"
    });
    expect(stored!.encryptedBindPass.toString("utf8")).toBe("ENC:super-secret");
    expect(stored!.isActive).toBe(false);
  });

  it("tests LDAP connection using stored encrypted password when bindPass is omitted", async () => {
    const close = vi.fn().mockResolvedValue(undefined);
    const bind = vi.fn().mockResolvedValue(undefined);
    const search = vi.fn().mockResolvedValue([{ dn: "uid=alice,ou=users,dc=example,dc=com", attributes: {} }]);
    const adapter: TLdapClientAdapter = {
      connect: vi.fn().mockResolvedValue({ bind, search, close })
    };

    const dal = {
      findByOrgId: vi.fn().mockResolvedValue(makeStoredRow()),
      findActiveByOrgSlug: vi.fn(),
      upsertByOrgId: vi.fn(),
      deleteByOrgId: vi.fn()
    } as unknown as TLdapSsoCeDALFactory;

    const service = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: dal,
      orgPermissionService: makeOrgPermissionService(true),
      kmsDataKeyService: makeKmsService(),
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
      ldapClientAdapter: adapter
    });

    const result = await service.testConnection(makeActor(), {
      url: "ldap://127.0.0.1:1389",
      bindDN: "cn=readonly,dc=example,dc=com",
      searchBase: "ou=users,dc=example,dc=com"
    });
    expect(result.ok).toBe(true);
    expect(result.sampleEntryCount).toBe(1);
    expect(bind).toHaveBeenCalledWith("cn=readonly,dc=example,dc=com", "service-secret");
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("authenticates user, syncs groups, and issues session tokens", async () => {
    const userEntries: TLdapSearchEntry[] = [
      {
        dn: "uid=alice,ou=users,dc=example,dc=com",
        attributes: {
          uid: "alice",
          mail: "alice@example.com",
          givenName: "Alice",
          sn: "Kim"
        }
      }
    ];
    const groupEntries: TLdapSearchEntry[] = [
      { dn: "cn=engineers,ou=groups,dc=example,dc=com", attributes: { cn: "engineers" } },
      { dn: "cn=platform,ou=groups,dc=example,dc=com", attributes: { cn: "platform" } }
    ];

    const serviceBind = vi.fn().mockResolvedValue(undefined);
    const serviceSearch = vi
      .fn()
      .mockResolvedValueOnce(userEntries)
      .mockResolvedValueOnce(groupEntries);
    const serviceClose = vi.fn().mockResolvedValue(undefined);

    const userBind = vi.fn().mockResolvedValue(undefined);
    const userClose = vi.fn().mockResolvedValue(undefined);

    const adapter: TLdapClientAdapter = {
      connect: vi
        .fn()
        .mockResolvedValueOnce({ bind: serviceBind, search: serviceSearch, close: serviceClose })
        .mockResolvedValueOnce({ bind: userBind, search: vi.fn(), close: userClose })
    };

    const provisionAndIssueTokens = vi.fn().mockResolvedValue({
      user: { id: "u-1", email: "alice@example.com", firstName: "Alice", lastName: "Kim" },
      accessToken: "jwt-access",
      refreshToken: "jwt-refresh"
    });

    const dal = {
      findByOrgId: vi.fn(),
      findActiveByOrgSlug: vi.fn().mockResolvedValue({
        config: makeStoredRow(),
        org: { id: "org-1", slug: "acme", name: "Acme" }
      }),
      upsertByOrgId: vi.fn(),
      deleteByOrgId: vi.fn()
    } as unknown as TLdapSsoCeDALFactory;

    const service = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: dal,
      orgPermissionService: makeOrgPermissionService(true),
      kmsDataKeyService: makeKmsService(),
      ssoCeSessionService: { provisionAndIssueTokens },
      ldapClientAdapter: adapter
    });

    const res = await service.authenticateWithLdap({
      organizationSlug: "acme",
      username: "alice",
      password: "UserPass123!",
      ip: "127.0.0.1",
      userAgent: "vitest"
    });

    expect(serviceBind).toHaveBeenCalledWith("cn=readonly,dc=example,dc=com", "service-secret");
    expect(userBind).toHaveBeenCalledWith("uid=alice,ou=users,dc=example,dc=com", "UserPass123!");
    expect(provisionAndIssueTokens).toHaveBeenCalledWith(
      expect.objectContaining({
        orgId: "org-1",
        email: "alice@example.com",
        firstName: "Alice",
        lastName: "Kim",
        groups: ["engineers", "platform"],
        manageGroupMemberships: true,
        autoProvisionUsers: true,
        authMethod: AuthMethod.LDAP,
        externalId: "alice"
      })
    );
    expect(res.organizationId).toBe("org-1");
    expect(serviceClose).toHaveBeenCalledTimes(1);
    expect(userClose).toHaveBeenCalledTimes(1);
  });

  it("rejects invalid password, missing user, and disallowed email domain", async () => {
    const dal = {
      findByOrgId: vi.fn(),
      findActiveByOrgSlug: vi.fn().mockResolvedValue({
        config: makeStoredRow({ allowedEmailDomains: ["corp.example"] }),
        org: { id: "org-1", slug: "acme", name: "Acme" }
      }),
      upsertByOrgId: vi.fn(),
      deleteByOrgId: vi.fn()
    } as unknown as TLdapSsoCeDALFactory;

    const makeSvc = (adapter: TLdapClientAdapter) =>
      ldapSsoCeServiceFactory({
        ldapSsoCeDAL: dal,
        orgPermissionService: makeOrgPermissionService(true),
        kmsDataKeyService: makeKmsService(),
        ssoCeSessionService: { provisionAndIssueTokens: vi.fn() },
        ldapClientAdapter: adapter
      });

    // Wrong password
    const wrongPassAdapter: TLdapClientAdapter = {
      connect: vi
        .fn()
        .mockResolvedValueOnce({
          bind: vi.fn().mockResolvedValue(undefined),
          search: vi.fn().mockResolvedValue([
            {
              dn: "uid=bob,ou=users,dc=example,dc=com",
              attributes: { mail: "bob@corp.example" }
            }
          ]),
          close: vi.fn().mockResolvedValue(undefined)
        })
        .mockResolvedValueOnce({
          bind: vi.fn().mockRejectedValue(new Error("Invalid Credentials")),
          search: vi.fn(),
          close: vi.fn().mockResolvedValue(undefined)
        })
    };
    await expect(
      makeSvc(wrongPassAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "bob",
        password: "wrong",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("Invalid LDAP credentials");

    // Disallowed domain
    const disallowedDomainAdapter: TLdapClientAdapter = {
      connect: vi
        .fn()
        .mockResolvedValueOnce({
          bind: vi.fn().mockResolvedValue(undefined),
          search: vi.fn().mockResolvedValue([
            {
              dn: "uid=eve,ou=users,dc=example,dc=com",
              attributes: { mail: "eve@untrusted.org" }
            }
          ]),
          close: vi.fn().mockResolvedValue(undefined)
        })
        .mockResolvedValueOnce({
          bind: vi.fn().mockResolvedValue(undefined),
          search: vi.fn(),
          close: vi.fn().mockResolvedValue(undefined)
        })
    };
    await expect(
      makeSvc(disallowedDomainAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "eve",
        password: "valid-password",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("not allowed by this organization's LDAP policy");

    // Missing user (0 matches)
    const missingUserAdapter: TLdapClientAdapter = {
      connect: vi.fn().mockResolvedValue({
        bind: vi.fn().mockResolvedValue(undefined),
        search: vi.fn().mockResolvedValue([]),
        close: vi.fn().mockResolvedValue(undefined)
      })
    };
    await expect(
      makeSvc(missingUserAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "ghost",
        password: "any-password",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("Invalid LDAP credentials");

    // Multiple entries matched
    const duplicateUserAdapter: TLdapClientAdapter = {
      connect: vi.fn().mockResolvedValue({
        bind: vi.fn().mockResolvedValue(undefined),
        search: vi.fn().mockResolvedValue([
          { dn: "uid=dup1,ou=users,dc=example,dc=com", attributes: { mail: "dup1@corp.example" } },
          { dn: "uid=dup2,ou=users,dc=example,dc=com", attributes: { mail: "dup2@corp.example" } }
        ]),
        close: vi.fn().mockResolvedValue(undefined)
      })
    };
    await expect(
      makeSvc(duplicateUserAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "dup",
        password: "any-password",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("Multiple LDAP entries matched");

    // Missing email attribute on LDAP entry
    const missingEmailAdapter: TLdapClientAdapter = {
      connect: vi.fn().mockResolvedValue({
        bind: vi.fn().mockResolvedValue(undefined),
        search: vi.fn().mockResolvedValue([
          { dn: "uid=nomail,ou=users,dc=example,dc=com", attributes: { uid: "nomail" } }
        ]),
        close: vi.fn().mockResolvedValue(undefined)
      })
    };
    await expect(
      makeSvc(missingEmailAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "nomail",
        password: "any-password",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("missing a valid email address");

    // Empty password blocked before connecting to LDAP (anonymous bind prevention)
    const neverConnectAdapter: TLdapClientAdapter = {
      connect: vi.fn()
    };
    await expect(
      makeSvc(neverConnectAdapter).authenticateWithLdap({
        organizationSlug: "acme",
        username: "bob",
        password: "",
        ip: "127.0.0.1",
        userAgent: "vitest"
      })
    ).rejects.toThrow("required");
    expect(neverConnectAdapter.connect).not.toHaveBeenCalled();
  });

  it("enforces SSO permissions on management methods and deletes config", async () => {
    const dal = {
      findByOrgId: vi.fn().mockResolvedValue(makeStoredRow()),
      findActiveByOrgSlug: vi.fn(),
      upsertByOrgId: vi.fn(),
      deleteByOrgId: vi.fn().mockResolvedValue(true)
    } as unknown as TLdapSsoCeDALFactory;

    const deniedService = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: dal,
      orgPermissionService: makeOrgPermissionService(false),
      kmsDataKeyService: makeKmsService(),
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() }
    });

    await expect(deniedService.getConfig(makeActor())).rejects.toThrow("do not have permission");
    await expect(deniedService.deleteConfig(makeActor())).rejects.toThrow("do not have permission");

    const allowedService = ldapSsoCeServiceFactory({
      ldapSsoCeDAL: dal,
      orgPermissionService: makeOrgPermissionService(true),
      kmsDataKeyService: makeKmsService(),
      ssoCeSessionService: { provisionAndIssueTokens: vi.fn() }
    });
    expect(await allowedService.deleteConfig(makeActor())).toEqual({ deleted: true });
  });
});
